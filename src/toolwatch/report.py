"""Human report. The limits section is part of the result, not a footer to skip."""


def render_markdown(report):
    lines = [
        "# toolwatch status",
        "",
        f"Observed at: {report.get('observed_at')}",
        "",
        "This report is from one location. It is not a multi-region SLA or uptime guarantee.",
        "",
        "## Limits",
        "",
    ]
    for item in report.get("limits") or []:
        lines.append(f"- {item}")
    lines.extend(["", "## Targets", ""])
    for row in report.get("targets") or []:
        lines.append(f"### {row.get('id')}: {row.get('status')}")
        if row.get("url"):
            lines.append(f"- url: {row.get('url')}")
        lines.append(f"- http_status: {row.get('http_status')}")
        lines.append(f"- latency_ms: {row.get('latency_ms')}")
        if row.get("content_type"):
            lines.append(f"- content_type: {row.get('content_type')}")
        if row.get("tls_not_after"):
            lines.append(f"- tls_not_after: {row.get('tls_not_after')} ({row.get('tls_days_remaining')} days)")
        if row.get("mcp_tools"):
            lines.append("- mcp_tools: " + ", ".join(row["mcp_tools"]))
        for detail in row.get("drift_details") or []:
            lines.append(f"- drift: {detail}")
        for detail in row.get("schema_errors") or []:
            lines.append(f"- schema: {detail}")
        if row.get("error"):
            lines.append(f"- error: {row.get('error')}")
        lines.append("")
    if not report.get("targets"):
        lines.append("No targets.")
        lines.append("")
    return "\n".join(lines)
