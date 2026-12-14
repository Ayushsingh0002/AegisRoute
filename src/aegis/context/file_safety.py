"""Shared bounded byte scanner; also shipped verbatim to the WSL reader."""
from aegis.context.safety import check_text

# Every alternative in safety.SECRET_TEXT includes one of these ASCII markers.
# The fast prefilter uses the same existing secret rule on a marker hit.
SECRET_MARKERS = (b'-----begin', b'sk-', b'ghp_', b'gho_', b'ghu_', b'ghs_', b'ghr_', b'github_pat_',
                  b'bearer', b'cookie', b'authorization', b'password', b'passwd',
                  *[left+separator+right for left,right in [(b'api',b'key'),(b'access',b'token'),
                      (b'refresh',b'token'),(b'client',b'secret')] for separator in [b'',b'_',b'-',b' ']])


def scan_secret_block(data):
    lower = data.lower()
    if any(marker in lower for marker in SECRET_MARKERS):
        check_text(data.decode('utf-8', errors='replace'))
