"""Read and check the whole-run Renode drive bus capture (no ROS dependencies)."""
import time

from openamrobot_sil import renode_fw



def audit_capture_file(path, *, window=None):
    """Audit the full file; count window uploads after the start and through the end cursor."""
    audit = renode_fw.SdoAudit(1)
    frames = 0
    window_uploads = 0
    after_frame, through_frame, not_before = window or (0, 0, 0.0)
    with open(path, encoding='utf-8') as f:
        for line in f:
            if not line.endswith('\n'):
                break  # a concurrent write can expose a partial last line, not a flushed frame
            stamp, _iface, frame = line.split()
            ident, data = frame.split('#')
            t = float(stamp.strip('()'))
            before = audit.uploads
            audit.feed(int(ident, 16), bytes.fromhex(data), t, len(ident) > 3)
            frames += 1
            if after_frame < frames <= through_frame and t >= not_before:
                window_uploads += audit.uploads - before
    summary = audit.summary()
    if window is not None:
        summary['window_uploads'] = window_uploads
    return frames, summary


def upload_counts_agree(uploads, fw_tx_total, boot_count):
    # The 100 ms counter report can lag the capture by up to one period per boot.
    return 0 <= uploads - fw_tx_total <= 6 * boot_count


def capture_is_complete(frames, live_frames):
    return frames >= live_frames > 1000


def assert_capture_evidence(frames, summary, live_frames, fw_tx_total, boot_count):
    assert summary['non_upload'] == 0, summary['examples']
    assert summary['overlaps'] == 0, summary['examples']
    assert capture_is_complete(frames, live_frames), ('capture frame count', frames, live_frames)
    assert boot_count > 0, 'no firmware boots reported'

    assert upload_counts_agree(summary['uploads'], fw_tx_total, boot_count), (
        'upload count differs', summary['uploads'], fw_tx_total)


def check_drive_capture(probe, restarted_boot):
    """Check bus progress after the reported restart and attribute counts over the full run."""
    def restart_reported():
        current = probe.status['boots'][-1]
        return (current['renode_start'] == restarted_boot['renode_start']
                and current['boot'] == restarted_boot['boot'] and current['seq'] is not None)

    assert probe.wait(restart_reported, 60.0), ('no report from restarted firmware', probe.status)
    start_frames = probe.audit['frames']
    # The bus topic can lag the file; fence off buffered old frames with their capture time.
    # Firmware reports have no comparable timestamp or on-wire boot ID. Use them only for
    # whole-run attribution, not as evidence that any particular in-window upload is theirs.
    not_before = time.time()
    observation = None

    def observe():
        nonlocal observation
        status, live = probe.status, probe.audit
        end_frames = live['frames']  # publisher's flushed prefix, not the file's moving EOF
        frames, summary = audit_capture_file(
            live['capture_file'], window=(start_frames, end_frames, not_before))
        tx, boots = status['fw_tx_total'], len(status['boots'])
        observation = frames, summary, end_frames, tx, boots
        if summary['non_upload'] or summary['overlaps']:
            return True
        return (capture_is_complete(frames, end_frames) and summary['window_uploads'] > 0
                and boots > 0 and upload_counts_agree(summary['uploads'], tx, boots))

    probe.wait(observe, 30.0, step=0.2)
    assert observation is not None, 'no capture or firmware status received during audit'
    frames, summary, end_frames, tx, boots = observation
    print('capture %s: %d frames; audit %s; firmware tx %d over %d boots' % (
        probe.audit['capture_file'], frames, {k: v for k, v in summary.items() if k != 'examples'},
        tx, boots))
    print('bus upload window from %.6f, frames (%d, %d]: %d uploads' % (
        not_before, start_frames, end_frames, summary['window_uploads']))
    assert_capture_evidence(frames, summary, end_frames, tx, boots)
    assert summary['window_uploads'] > 0, ('no fresh uploads in the capture window',
                                           not_before, start_frames, end_frames)
