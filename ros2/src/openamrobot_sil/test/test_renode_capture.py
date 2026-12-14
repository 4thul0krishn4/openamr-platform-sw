"""Exercise the Renode integration audit with offline candump captures."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from openamrobot_sil.renode_fw import candump_line

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'test_integration'))
import renode_capture  # noqa: E402
from renode_capture import assert_capture_evidence, audit_capture_file, check_drive_capture  # noqa: E402

RESTARTED = {'renode_start': 2, 'boot': 1}


def write_capture(tmp_path, uploads, *, foreign_download=False, overlap=False, frames=2264,
                  window=None):
    path = tmp_path / 'drive.log'
    traffic = []
    # Use the firmware's round-robin objects, spaced at the observed slow run's
    # scale (20 ms virtual at about 0.29x wall time). The parser sees real candump syntax.
    objects = ('6c6001', '6c6002', '416000', '3f6000', '262005')
    for i in range(uploads):
        obj = objects[i % len(objects)]
        t = i * 0.070
        traffic.append((t, 0x601, bytes.fromhex('40' + obj + '00000000')))
        if not (overlap and i == 0):
            traffic.append((t + 0.005, 0x581, bytes.fromhex('43' + obj + '00000000')))
    if overlap:
        traffic[1] = (0.010, *traffic[1][1:])
    if foreign_download:
        traffic.append((uploads * 0.070, 0x601, bytes.fromhex('2f60600003000000')))
    traffic.extend((i * 0.010, 0x201, bytes(8)) for i in range(frames - len(traffic)))
    path.write_text(''.join(candump_line(t, 'vcan_drive', ident, data) + '\n'
                            for t, ident, data in sorted(traffic)), encoding='utf-8')
    return audit_capture_file(path, window=window)


def test_slow_firmware_capture_passes(tmp_path):
    frames, summary = write_capture(tmp_path, 198, window=(1300, 2264, 13.60))
    assert frames == 2264
    assert summary['uploads'] == 198 and summary['responses'] == 198
    assert summary['window_uploads'] == 3
    assert_capture_evidence(frames, summary, live_frames=2264, fw_tx_total=193, boot_count=3)


def test_whole_capture_accepts_maximum_counter_lag(tmp_path):
    frames, summary = write_capture(tmp_path, 48)
    assert_capture_evidence(frames, summary, 2264, 30, 3)


class CaptureProbe:
    """Feed scripted topic deliveries to the actual integration audit caller."""

    def __init__(self, path, upload_time, initial_tx, updates, upload_frame=1000):
        pdo = candump_line(99.80, 'vcan_drive', 0x201, bytes(8)) + '\n'
        upload = candump_line(upload_time, 'vcan_drive', 0x601,
                              bytes.fromhex('406c600100000000')) + '\n'
        tail = candump_line(100.20, 'vcan_drive', 0x201, bytes(8)) + '\n'
        self.lines = [pdo] * (upload_frame - 1) + [upload] + [tail] * (1002 - upload_frame)
        self.path, self.updates = path, updates
        self.audit = {'capture_file': str(path), 'frames': 999}
        self.status = {'boots': [{}, {}, {**RESTARTED, 'seq': 1}], 'fw_tx_total': initial_tx}
        self.seen = []

    def wait(self, condition, timeout, step=0.05):
        if timeout == 60.0:
            return condition()
        for cursor, readable, tx in self.updates:
            self.path.write_text(''.join(self.lines[:readable]), encoding='utf-8')
            self.audit['frames'], self.status['fw_tx_total'] = cursor, tx
            self.seen.append(cursor)
            if condition():
                return True
        return False


@pytest.mark.parametrize('first_cursor,first_readable', [(1000, 1002), (1002, 1001)],
                         ids=['floor', 'file-behind-cursor'])
def test_caller_waits_for_complete_capture(tmp_path, monkeypatch, first_cursor, first_readable):
    monkeypatch.setattr(renode_capture, 'time', SimpleNamespace(time=lambda: 100.00))
    # Whole-run TX is unchanged; timestamped bus activity alone establishes fresh progress.
    probe = CaptureProbe(tmp_path / 'drive.log', 100.10, 1,
                         [(first_cursor, first_readable, 1), (1002, 1002, 1)])
    check_drive_capture(probe, RESTARTED)
    assert probe.seen == [first_cursor, 1002]


@pytest.mark.parametrize('upload_time,upload_frame,cursor', [(99.90, 1000, 1002), (100.10, 1002, 1001)],
                         ids=['stale-upload-and-delayed-tx', 'upload-beyond-flush'])
def test_caller_rejects_missing_in_window_upload(tmp_path, monkeypatch, upload_time, upload_frame,
                                                 cursor):
    monkeypatch.setattr(renode_capture, 'time', SimpleNamespace(time=lambda: 100.00))
    probe = CaptureProbe(tmp_path / 'drive.log', upload_time, 0, [(cursor, 1002, 1)], upload_frame)
    with pytest.raises(AssertionError, match='no fresh uploads'):
        check_drive_capture(probe, RESTARTED)


@pytest.mark.parametrize('uploads, fw_tx_total, boot_count, frames, live_frames, reason', [
    (0, 0, 3, 0, 2264, 'capture frame count'),
    (198, 193, 3, 1500, 2264, 'capture frame count'),
    (198, 193, 3, 1000, 1000, 'capture frame count'),
    (5, 0, 0, 2264, 2264, 'firmware boots'),
    (212, 193, 3, 2264, 2264, 'upload count differs'),
    (201, 202, 3, 2264, 2264, 'upload count differs'),
], ids=['empty', 'truncated', 'too-few-frames', 'no-boots', 'extra-uploads', 'missing-uploads'])
def test_inadequate_capture_fails(tmp_path, uploads, fw_tx_total, boot_count, frames,
                                  live_frames, reason):
    frames, summary = write_capture(tmp_path, uploads, frames=frames)
    with pytest.raises(AssertionError, match=reason):
        assert_capture_evidence(frames, summary, live_frames, fw_tx_total, boot_count)


def test_foreign_sdo_download_fails(tmp_path):
    frames, summary = write_capture(tmp_path, 198, foreign_download=True)
    with pytest.raises(AssertionError, match='non-upload request'):
        assert_capture_evidence(frames, summary, 2264, 193, 3)


def test_overlapping_upload_fails(tmp_path):
    frames, summary = write_capture(tmp_path, 198, overlap=True)
    with pytest.raises(AssertionError, match='outstanding'):
        assert_capture_evidence(frames, summary, 2264, 193, 3)
