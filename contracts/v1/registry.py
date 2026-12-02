"""Registry used to validate and export public schemas."""

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.contracts.v1.models import (
    AgentEventEnvelope,
    AgentRegistration,
    AgentSecurityEvent,
    Asset,
    AssetRelation,
    ComponentDetection,
    ComponentFingerprint,
    ComponentTrafficObservation,
    Decision,
    Evidence,
    Finding,
    ModelUsage,
    Policy,
    Signal,
)

type ContractType = type[ContractModel]

CONTRACT_TYPES: tuple[ContractType, ...] = (
    AgentEventEnvelope,
    AgentRegistration,
    AgentSecurityEvent,
    Asset,
    AssetRelation,
    ComponentDetection,
    ComponentFingerprint,
    ComponentTrafficObservation,
    Decision,
    Evidence,
    Finding,
    ModelUsage,
    Policy,
    Signal,
)
