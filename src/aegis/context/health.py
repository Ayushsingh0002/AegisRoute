"""Closed, read-only acquisition receipt interpretation. No process authority."""

ERRORS = ('errors', 'invalid_records', 'oversize_records')
COUNTS = (*ERRORS, 'pending_files')
NATIVE = {'codex', 'claude-code', 'claude-desktop'}


def count(value):
    return type(value) is int and 0 <= value <= 2**63 - 1


def sync_observation(receipt, provider):
    """Last completed pass only; lifetime totals cannot establish current failure.

    This is local self-reported evidence, not exact process identity, configured
    root coverage, archive integrity, or proof that every message was acquired.
    Never return source_errors/failure_types, file names or exception values.
    """
    def report(health, reason):
        return dict(health=health, reason=reason)
    if provider not in NATIVE | {'exports'} or not isinstance(receipt, dict):
        return report('unknown', 'unsupported_receipt')
    sync = receipt.get('last_sync')
    if not isinstance(sync, dict):
        return report('unknown', 'sync_missing')
    if any(count(sync.get(name)) and sync[name] > 0 for name in ERRORS):
        return report('error', 'sync_failed')
    if any(not count(sync.get(name)) for name in COUNTS):
        return report('unknown', 'sync_counters_unknown')
    if not count(receipt.get('cycles')) or receipt['cycles'] == 0:
        return report('unknown', 'no_completed_cycle')
    if receipt.get('sync_state') != 'completed':
        return report('unknown', 'sync_completion_unconfirmed')
    if provider in NATIVE and (not count(sync.get('discovered')) or sync['discovered'] == 0):
        return report('unknown', 'source_inventory_unknown_or_empty')
    if sync['pending_files'] > 0:
        return report('unknown', 'sync_pending')
    for name in ('unknown_scope_files', 'rejected_files'):
        if name in sync and (not count(sync[name]) or sync[name] > 0):
            return report('unknown', 'source_selection_incomplete')
    if 'source_errors' in sync and (not isinstance(sync['source_errors'], list) or sync['source_errors']):
        return report('unknown', 'source_observation_incomplete')
    for name in ('inline_image_backfill', 'image_artifacts'):
        if name not in sync:
            continue  # Not every adapter has a native image pass.
        image = sync[name]
        if not isinstance(image, dict):
            return report('unknown', 'attachment_observation_unknown')
        if image.get('state') == 'warning' or any(count(image.get(k)) and image[k] > 0 for k in ERRORS):
            return report('error', 'attachment_pass_failed')
        required = ('errors', 'pending_files') if name == 'inline_image_backfill' else ('captured', 'retry', 'refused')
        if any(not count(image.get(key)) for key in required):
            return report('unknown', 'attachment_observation_unknown')
        if 'state' in image and image['state'] not in {'ready', 'ok', 'completed'}:
            return report('unknown', 'attachment_observation_unknown')
        for key in (*COUNTS, 'retry', 'refused'):
            if key in image and (not count(image[key]) or image[key] > 0):
                return report('unknown', 'attachment_incomplete')
    return report('ok', 'completed_sync_reported')
