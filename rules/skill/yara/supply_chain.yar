rule AgentGuard_Skill_Coordinated_Supply_Chain
{
    meta:
        rule_id = "S-YARA-GENERIC-001"
        version = "1.1.0"
        severity = "high"
        owner = "skill-security"

    strings:
        $capability = "agentguard_high_impact_capability"
        $trigger = "agentguard_automatic_trigger"
        $external = "agentguard_external_transfer"

    condition:
        2 of them
}
