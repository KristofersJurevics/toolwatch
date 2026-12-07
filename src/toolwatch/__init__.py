"""Freshness probes for HTTP and MCP endpoints. Not an SLA."""
from .probe import check_targets

__all__ = ["check_targets"]
