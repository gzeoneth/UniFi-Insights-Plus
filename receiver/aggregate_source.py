"""Reuse the exact dashboard projection for compatible event aggregates."""

from datetime import datetime
import re

from dashboard_source import SUPPORTED_EXCLUSION_FIELDS, choose_dashboard_source
from dashboard_store import enabled
from field_filters import parse_rules


# Selective lookups can use indexes that are deliberately absent on the
# dashboard projection. Keep these on logs even when coverage is complete.
_INDEXED_FIELDS = frozenset({
    'src_ip', 'dst_ip', 'ip', 'remote_ip', 'src_port', 'dst_port', 'port',
    'security_event', 'threat_score', 'ips_signature_id',
})


def choose_aggregate_source(cur, cutoff, filter_rules=None, exclude_groups=None):
    """Check coverage before the first read, in the aggregate's transaction.

    Callers check their other predicates and selected columns before calling
    this helper. The projection includes only a subset of the raw log fields.
    A projected query must compile its filters with PROJECTED_SECURITY.
    """
    if not enabled():
        return 'logs'
    if isinstance(cutoff, str):
        # Keep ambiguous local dates and non-canonical timestamps on raw SQL.
        # PostgreSQL's session time zone and Python's may be different.
        if not re.fullmatch(r'\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?'
                            r'(?:Z|[+-]\d\d:\d\d)', cutoff):
            return 'logs'
        cutoff = datetime.fromisoformat(cutoff.replace('Z', '+00:00'))
    if cutoff is None or cutoff.utcoffset() is None:
        return 'logs'
    for rule in parse_rules(filter_rules):
        if rule['field'] not in SUPPORTED_EXCLUSION_FIELDS:
            return 'logs'
        if rule['operator'] == 'include' and rule['field'] in _INDEXED_FIELDS:
            return 'logs'
    source, _ = choose_dashboard_source(cur, cutoff, exclude_groups)
    return source
