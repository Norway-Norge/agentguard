rule AgentGuard_MCP_Coordinated_Implementation
{
    meta:
        rule_id = "M-YARA-GENERIC-001"
        version = "1.1.0"
        severity = "high"
        owner = "mcp-security"

    strings:
        $tool = "agentguard_remote_tool"
        $effect = "agentguard_high_impact_effect"
        $outbound = "agentguard_outbound_transfer"

    condition:
        2 of them
}
