"""Authoritative plans-v2 module registry and dependency validation."""

from __future__ import annotations

from collections import deque

from agentshield.agentguard.security_pipeline.common.contracts import (
    ArchitectureIssue,
    ArchitectureReport,
    CapabilityOwnership,
    DataContractSpec,
    MilestoneSpec,
    ModuleSpec,
    PipelineSpec,
)
from agentshield.agentguard.security_pipeline.common.enums import ImplementationStatus, ModuleId, TargetType

_PLAN_ROOT = "docs/superpowers/plans-v2"
_V1 = "1.1.0"

MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec(
        module_id=ModuleId.M00,
        name="总览与模块依赖",
        responsibility="公共术语、合同、依赖顺序和集成门槛",
        inputs=("总方案", "M01-M10 子模块方案", "AcceptanceReport", "ReleaseDecision"),
        outputs=("ArchitectureRegistry", "PipelineSpec", "MilestoneSpec"),
        downstream=tuple(module_id for module_id in ModuleId if module_id is not ModuleId.M00),
        plan_path=f"{_PLAN_ROOT}/00_总览与模块依赖/总览与模块依赖_实施方案_V1.1.md",
        status=ImplementationStatus.FOUNDATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M01,
        name="统一输入与上下文建模",
        responsibility="输入识别、安全解包、资产和 Skill/MCP 上下文",
        inputs=("Skill/MCP 输入", "InputPolicy"),
        outputs=(
            "ResolvedInput",
            "AssetInventory",
            "SkillContext",
            "McpSourceContext",
            "McpRemoteContext",
        ),
        downstream=(
            ModuleId.M02,
            ModuleId.M03,
            ModuleId.M05,
            ModuleId.M06,
        ),
        plan_path=f"{_PLAN_ROOT}/01_统一输入与上下文建模/统一输入与上下文建模_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M02,
        name="统一 Finding 与证据聚类",
        responsibility="Finding Schema、证据图、根因簇和静动态融合",
        inputs=("Finding", "TaintPath", "DynamicEvidence", "ResolvedInput"),
        outputs=("Finding", "TaintPath", "RootCauseCluster", "AttackPath"),
        downstream=(ModuleId.M04, ModuleId.M07, ModuleId.M09),
        plan_path=f"{_PLAN_ROOT}/02_统一Finding与证据聚类/统一Finding与证据聚类_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M03,
        name="恶意 Skill 多引擎静态检测",
        responsibility="Skill 正则、AST、污点、YARA、依赖和权限检测",
        inputs=("ResolvedInput", "AssetInventory", "SkillContext", "RuleBundle"),
        outputs=("Finding", "TaintPath"),
        downstream=(ModuleId.M02,),
        plan_path=f"{_PLAN_ROOT}/03_恶意Skill多引擎静态检测/恶意Skill多引擎静态检测_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M04,
        name="恶意 Skill 风险评分与安装 Gate",
        responsibility="Skill 置信度、攻击链评分、Hard Block 和安装建议",
        inputs=("RootCauseCluster", "AttackPath", "TaintPath", "RuleBundle"),
        outputs=("SkillRiskDecision",),
        downstream=(ModuleId.M09,),
        plan_path=f"{_PLAN_ROOT}/04_恶意Skill风险评分与安装Gate/恶意Skill风险评分与安装Gate_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M05,
        name="MCP Server 静态源码检测",
        responsibility="MCP 对象抽取、多引擎源码、协议和 Schema 检测",
        inputs=("ResolvedInput", "AssetInventory", "McpSourceContext", "RuleBundle"),
        outputs=("Finding", "TaintPath", "DynamicTestCandidate"),
        downstream=(ModuleId.M02, ModuleId.M06),
        plan_path=f"{_PLAN_ROOT}/05_MCP_Server静态源码检测/MCP_Server静态源码检测_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M06,
        name="MCP Server 远程动态检测",
        responsibility="授权动态调用、Oracle、快照和 Rug Pull 检测",
        inputs=("ResolvedInput", "McpRemoteContext", "DynamicTestCandidate", "RuleBundle"),
        outputs=("Finding", "DynamicEvidence", "TaintPath"),
        downstream=(ModuleId.M02,),
        plan_path=f"{_PLAN_ROOT}/06_MCP_Server远程动态检测/MCP_Server远程动态检测_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M07,
        name="MCP 风险聚合与接入 Gate",
        responsibility="MCP 静动态聚合、Hard Block、接入和监控策略",
        inputs=("RootCauseCluster", "AttackPath", "TaintPath", "DynamicEvidence", "RuleBundle"),
        outputs=("McpRiskDecision",),
        downstream=(ModuleId.M09,),
        plan_path=f"{_PLAN_ROOT}/07_MCP风险聚合与接入Gate/MCP风险聚合与接入Gate_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M08,
        name="规则配置、版本与测试验证",
        responsibility="规则注册、校准、测试、灰度、签名和回滚",
        inputs=("RuleSource", "CalibrationCorpus"),
        outputs=("RuleBundle", "RuleReleaseReport"),
        downstream=(
            ModuleId.M03,
            ModuleId.M04,
            ModuleId.M05,
            ModuleId.M06,
            ModuleId.M07,
        ),
        plan_path=f"{_PLAN_ROOT}/08_规则配置版本与测试验证/规则配置版本与测试验证_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M09,
        name="工程接口、存储与报告",
        responsibility="任务、API、持久化、报告、审批和策略 Gate",
        inputs=(
            "Finding",
            "TaintPath",
            "RootCauseCluster",
            "AttackPath",
            "DynamicEvidence",
            "RuleBundle",
            "SkillRiskDecision",
            "McpRiskDecision",
        ),
        outputs=("ScanReport", "PolicyGateResult"),
        downstream=(ModuleId.M10,),
        plan_path=f"{_PLAN_ROOT}/09_工程接口存储与报告/工程接口存储与报告_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
    ModuleSpec(
        module_id=ModuleId.M10,
        name="实施路线与整体验收",
        responsibility="分阶段实施、量化验收和发布决策",
        inputs=(
            "ArchitectureRegistry",
            "PipelineSpec",
            "MilestoneSpec",
            "ScanReport",
            "PolicyGateResult",
            "RuleReleaseReport",
        ),
        outputs=("AcceptanceReport", "ReleaseDecision"),
        downstream=(),
        plan_path=f"{_PLAN_ROOT}/10_实施路线与整体验收/实施路线与整体验收_实施方案_V1.1.md",
        status=ImplementationStatus.IMPLEMENTATION_COMPLETE,
    ),
)

DATA_CONTRACTS: tuple[DataContractSpec, ...] = (
    DataContractSpec(
        name="ArchitectureRegistry",
        schema_owner=ModuleId.M00,
        producers=(ModuleId.M00,),
        consumers=(ModuleId.M10,),
        contract_version=_V1,
        description="模块职责、公共合同和唯一能力所有权注册表",
    ),
    DataContractSpec(
        name="PipelineSpec",
        schema_owner=ModuleId.M00,
        producers=(ModuleId.M00,),
        consumers=(ModuleId.M10,),
        contract_version=_V1,
        description="三类目标的强制阶段及可选阶段插入位置",
    ),
    DataContractSpec(
        name="MilestoneSpec",
        schema_owner=ModuleId.M00,
        producers=(ModuleId.M00,),
        consumers=(ModuleId.M10,),
        contract_version=_V1,
        description="分阶段模块集合和可验证退出条件",
    ),
    DataContractSpec(
        name="ResolvedInput",
        schema_owner=ModuleId.M01,
        producers=(ModuleId.M01,),
        consumers=(ModuleId.M02, ModuleId.M03, ModuleId.M05, ModuleId.M06),
        contract_version=_V1,
        description="稳定目标标识、内容哈希和隔离输入位置",
    ),
    DataContractSpec(
        name="AssetInventory",
        schema_owner=ModuleId.M01,
        producers=(ModuleId.M01,),
        consumers=(ModuleId.M03, ModuleId.M05),
        contract_version=_V1,
        description="规范化资产、文件角色、语言、依赖和入口清单",
    ),
    DataContractSpec(
        name="SkillContext",
        schema_owner=ModuleId.M01,
        producers=(ModuleId.M01,),
        consumers=(ModuleId.M03,),
        contract_version=_V1,
        description="Skill Manifest、入口、权限和自动触发上下文",
    ),
    DataContractSpec(
        name="McpSourceContext",
        schema_owner=ModuleId.M01,
        producers=(ModuleId.M01,),
        consumers=(ModuleId.M05,),
        contract_version=_V1,
        description="MCP Tool、Handler、Schema 和能力上下文",
    ),
    DataContractSpec(
        name="McpRemoteContext",
        schema_owner=ModuleId.M01,
        producers=(ModuleId.M01,),
        consumers=(ModuleId.M06,),
        contract_version=_V1,
        description="已授权 MCP 远程目标和安全预算",
    ),
    DataContractSpec(
        name="Finding",
        schema_owner=ModuleId.M02,
        producers=(ModuleId.M03, ModuleId.M05, ModuleId.M06),
        consumers=(ModuleId.M02, ModuleId.M09),
        contract_version=_V1,
        description="所有引擎必须使用的统一发现合同",
    ),
    DataContractSpec(
        name="TaintPath",
        schema_owner=ModuleId.M02,
        producers=(ModuleId.M03, ModuleId.M05, ModuleId.M06),
        consumers=(ModuleId.M02, ModuleId.M04, ModuleId.M07, ModuleId.M09),
        contract_version=_V1,
        description="Skill/MCP 共用的完整多标签污点语义合同",
    ),
    DataContractSpec(
        name="RootCauseCluster",
        schema_owner=ModuleId.M02,
        producers=(ModuleId.M02,),
        consumers=(ModuleId.M04, ModuleId.M07, ModuleId.M09),
        contract_version=_V1,
        description="去重后的根因簇和独立证据统计",
    ),
    DataContractSpec(
        name="AttackPath",
        schema_owner=ModuleId.M02,
        producers=(ModuleId.M02,),
        consumers=(ModuleId.M04, ModuleId.M07, ModuleId.M09),
        contract_version=_V1,
        description="可解释 Source 到 Impact 路径",
    ),
    DataContractSpec(
        name="DynamicTestCandidate",
        schema_owner=ModuleId.M05,
        producers=(ModuleId.M05,),
        consumers=(ModuleId.M06,),
        contract_version=_V1,
        description="由 MCP 静态检测生成的最小破坏动态候选",
    ),
    DataContractSpec(
        name="DynamicEvidence",
        schema_owner=ModuleId.M06,
        producers=(ModuleId.M06,),
        consumers=(ModuleId.M02, ModuleId.M07, ModuleId.M09),
        contract_version=_V1,
        description="动态调用、Oracle、副作用和快照证据",
    ),
    DataContractSpec(
        name="RuleBundle",
        schema_owner=ModuleId.M08,
        producers=(ModuleId.M08,),
        consumers=(
            ModuleId.M03,
            ModuleId.M04,
            ModuleId.M05,
            ModuleId.M06,
            ModuleId.M07,
        ),
        contract_version=_V1,
        description="签名且版本化的规则、评分和测试配置",
    ),
    DataContractSpec(
        name="RuleReleaseReport",
        schema_owner=ModuleId.M08,
        producers=(ModuleId.M08,),
        consumers=(ModuleId.M10,),
        contract_version=_V1,
        description="规则包指标、发布状态、签名和回滚信息",
    ),
    DataContractSpec(
        name="SkillRiskDecision",
        schema_owner=ModuleId.M04,
        producers=(ModuleId.M04,),
        consumers=(ModuleId.M09,),
        contract_version=_V1,
        description="Skill 分数、Hard Block、建议和计算轨迹",
    ),
    DataContractSpec(
        name="McpRiskDecision",
        schema_owner=ModuleId.M07,
        producers=(ModuleId.M07,),
        consumers=(ModuleId.M09,),
        contract_version=_V1,
        description="MCP 分数、Hard Block、接入建议和计算轨迹",
    ),
    DataContractSpec(
        name="ScanReport",
        schema_owner=ModuleId.M09,
        producers=(ModuleId.M09,),
        consumers=(ModuleId.M10,),
        contract_version=_V1,
        description="包含目标哈希、规则版本和完整计算轨迹的报告",
    ),
    DataContractSpec(
        name="PolicyGateResult",
        schema_owner=ModuleId.M09,
        producers=(ModuleId.M09,),
        consumers=(ModuleId.M10,),
        contract_version=_V1,
        description="与报告建议一致的 CI/CD 或接入策略结果",
    ),
    DataContractSpec(
        name="AcceptanceReport",
        schema_owner=ModuleId.M10,
        producers=(ModuleId.M10,),
        consumers=(ModuleId.M00,),
        contract_version=_V1,
        description="模块和端到端验收结果及发布结论",
    ),
    DataContractSpec(
        name="ReleaseDecision",
        schema_owner=ModuleId.M10,
        producers=(ModuleId.M10,),
        consumers=(ModuleId.M00,),
        contract_version=_V1,
        description="基于量化门槛形成的发布、限制、阻断或回滚结论",
    ),
)

CAPABILITY_OWNERSHIP: tuple[CapabilityOwnership, ...] = (
    CapabilityOwnership(capability_id="chapter_1", title="目标、范围与原则", owner=ModuleId.M00),
    CapabilityOwnership(capability_id="chapter_2", title="威胁模型与输入", owner=ModuleId.M01),
    CapabilityOwnership(capability_id="chapter_3", title="总体架构与数据流", owner=ModuleId.M00),
    CapabilityOwnership(capability_id="chapter_4", title="Finding 与证据图", owner=ModuleId.M02),
    CapabilityOwnership(capability_id="chapter_5", title="Skill 检测", owner=ModuleId.M03),
    CapabilityOwnership(capability_id="chapter_6", title="Skill 评分", owner=ModuleId.M04),
    CapabilityOwnership(capability_id="chapter_7", title="MCP 静态检测", owner=ModuleId.M05),
    CapabilityOwnership(capability_id="chapter_8", title="MCP 动态检测", owner=ModuleId.M06),
    CapabilityOwnership(capability_id="chapter_9", title="MCP 风险聚合", owner=ModuleId.M07),
    CapabilityOwnership(capability_id="chapter_10", title="规则测试治理", owner=ModuleId.M08),
    CapabilityOwnership(capability_id="chapter_11", title="工程、存储与接口", owner=ModuleId.M09),
    CapabilityOwnership(capability_id="chapter_12", title="实施路线与验收", owner=ModuleId.M10),
    CapabilityOwnership(capability_id="appendix_A", title="Skill 规则", owner=ModuleId.M03),
    CapabilityOwnership(capability_id="appendix_B", title="MCP 静态规则", owner=ModuleId.M05),
    CapabilityOwnership(capability_id="appendix_C", title="MCP 动态用例", owner=ModuleId.M06),
    CapabilityOwnership(capability_id="appendix_D", title="配置与代码示例", owner=ModuleId.M08),
)

PIPELINES: tuple[PipelineSpec, ...] = (
    PipelineSpec(
        target_type=TargetType.SKILL,
        stages=(ModuleId.M01, ModuleId.M03, ModuleId.M02, ModuleId.M04, ModuleId.M09),
    ),
    PipelineSpec(
        target_type=TargetType.MCP_SOURCE,
        stages=(ModuleId.M01, ModuleId.M05, ModuleId.M02, ModuleId.M07, ModuleId.M09),
        optional_stages=(ModuleId.M06,),
        optional_stage_after={ModuleId.M06: ModuleId.M05},
    ),
    PipelineSpec(
        target_type=TargetType.MCP_REMOTE,
        stages=(ModuleId.M01, ModuleId.M06, ModuleId.M02, ModuleId.M07, ModuleId.M09),
        optional_stages=(ModuleId.M05,),
        optional_stage_after={ModuleId.M05: ModuleId.M01},
    ),
)

MILESTONES: tuple[MilestoneSpec, ...] = (
    MilestoneSpec(
        milestone_id="P1",
        name="公共基础",
        modules=(ModuleId.M00, ModuleId.M01, ModuleId.M02, ModuleId.M08),
        exit_criteria=("公共合同版本化", "Finding 可聚类", "规则可校验"),
    ),
    MilestoneSpec(
        milestone_id="P2",
        name="Skill 静态与 Gate",
        modules=(ModuleId.M03, ModuleId.M04),
        exit_criteria=("Skill MVP 通过模块验收", "HB-01 至 HB-06 有正负测试"),
    ),
    MilestoneSpec(
        milestone_id="P3",
        name="MCP 源码",
        modules=(ModuleId.M05,),
        exit_criteria=("MCP 源码 MVP 通过模块验收", "可生成动态候选"),
    ),
    MilestoneSpec(
        milestone_id="P4",
        name="MCP 动态与 Gate",
        modules=(ModuleId.M06, ModuleId.M07),
        exit_criteria=("授权动态测试通过", "MHB-01 至 MHB-08 有正负测试"),
    ),
    MilestoneSpec(
        milestone_id="P5",
        name="平台与整体验收",
        modules=(ModuleId.M09, ModuleId.M10),
        exit_criteria=("报告与 Gate 一致", "量化指标达到发布门槛"),
    ),
)

RUNTIME_EDGES: tuple[tuple[ModuleId, ModuleId], ...] = (
    (ModuleId.M01, ModuleId.M03),
    (ModuleId.M01, ModuleId.M05),
    (ModuleId.M01, ModuleId.M06),
    (ModuleId.M03, ModuleId.M02),
    (ModuleId.M05, ModuleId.M02),
    (ModuleId.M05, ModuleId.M06),
    (ModuleId.M06, ModuleId.M02),
    (ModuleId.M02, ModuleId.M04),
    (ModuleId.M02, ModuleId.M07),
    (ModuleId.M04, ModuleId.M09),
    (ModuleId.M07, ModuleId.M09),
)


def topological_runtime_order() -> tuple[ModuleId, ...]:
    """Return runtime module order or an empty tuple when the graph has a cycle."""
    nodes = {node for edge in RUNTIME_EDGES for node in edge}
    adjacency: dict[ModuleId, set[ModuleId]] = {node: set() for node in nodes}
    indegree: dict[ModuleId, int] = dict.fromkeys(nodes, 0)
    for source, destination in RUNTIME_EDGES:
        if destination not in adjacency[source]:
            adjacency[source].add(destination)
            indegree[destination] += 1
    queue = deque(sorted((node for node in nodes if indegree[node] == 0), key=str))
    ordered: list[ModuleId] = []
    while queue:
        node = queue.popleft()
        ordered.append(node)
        for destination in sorted(adjacency[node], key=str):
            indegree[destination] -= 1
            if indegree[destination] == 0:
                queue.append(destination)
    return tuple(ordered) if len(ordered) == len(nodes) else ()


def validate_architecture() -> ArchitectureReport:
    """Validate ownership, contracts, paths, and runtime ordering."""
    issues: list[ArchitectureIssue] = []
    module_ids = {module.module_id for module in MODULES}
    expected_capabilities = {
        *(f"chapter_{number}" for number in range(1, 13)),
        *(f"appendix_{letter}" for letter in "ABCD"),
    }
    actual_capabilities = [item.capability_id for item in CAPABILITY_OWNERSHIP]
    if set(actual_capabilities) != expected_capabilities or len(actual_capabilities) != len(
        expected_capabilities
    ):
        issues.append(
            ArchitectureIssue(
                code="capability_ownership_incomplete",
                message="chapters 1-12 and appendices A-D must each have exactly one owner",
            )
        )
    contract_names = [contract.name for contract in DATA_CONTRACTS]
    if len(contract_names) != len(set(contract_names)):
        issues.append(
            ArchitectureIssue(
                code="duplicate_contract",
                message="cross-module contract names must be unique",
            )
        )
    declared_contracts = set(contract_names)
    module_outputs = {(module.module_id, output) for module in MODULES for output in module.outputs}
    uncovered_outputs = sorted(
        output
        for module in MODULES
        for output in module.outputs
        if output not in declared_contracts
    )
    if uncovered_outputs:
        issues.append(
            ArchitectureIssue(
                code="unregistered_module_output",
                message=f"module outputs require contracts: {', '.join(uncovered_outputs)}",
            )
        )
    for contract in DATA_CONTRACTS:
        referenced = {contract.schema_owner, *contract.producers, *contract.consumers}
        if not referenced.issubset(module_ids):
            issues.append(
                ArchitectureIssue(
                    code="unknown_contract_module",
                    message=f"{contract.name} references an unknown module",
                    modules=tuple(sorted(referenced - module_ids, key=str)),
                )
            )
        invalid_producers = tuple(
            producer
            for producer in contract.producers
            if (producer, contract.name) not in module_outputs
        )
        if invalid_producers:
            issues.append(
                ArchitectureIssue(
                    code="producer_output_mismatch",
                    message=f"{contract.name} is not declared as an output by every producer",
                    modules=invalid_producers,
                )
            )
        invalid_consumers = tuple(
            consumer
            for consumer in contract.consumers
            if contract.name
            not in next(module.inputs for module in MODULES if module.module_id is consumer)
        )
        if invalid_consumers:
            issues.append(
                ArchitectureIssue(
                    code="consumer_input_mismatch",
                    message=f"{contract.name} is not declared as an input by every consumer",
                    modules=invalid_consumers,
                )
            )
        if not contract.producers or not contract.consumers:
            issues.append(
                ArchitectureIssue(
                    code="orphan_contract",
                    message=f"{contract.name} requires producers and consumers",
                )
            )
    if not topological_runtime_order():
        issues.append(
            ArchitectureIssue(
                code="runtime_cycle",
                message="runtime module dependencies must be acyclic",
            )
        )
    for pipeline in PIPELINES:
        for include_optional in (False, True):
            stages = pipeline.materialized_stages(include_optional=include_optional)
            variant = "optional" if include_optional else "mandatory"
            if stages[0] is not ModuleId.M01 or stages[-1] is not ModuleId.M09:
                issues.append(
                    ArchitectureIssue(
                        code="invalid_pipeline_boundary",
                        message=(
                            f"{pipeline.target_type} {variant} path must start at M01 "
                            "and finish at M09"
                        ),
                    )
                )
            if stages.count(ModuleId.M02) != 1:
                issues.append(
                    ArchitectureIssue(
                        code="finding_schema_bypass",
                        message=f"{pipeline.target_type} {variant} path must cross M02 once",
                    )
                )
                continue
            gate = ModuleId.M04 if pipeline.target_type is TargetType.SKILL else ModuleId.M07
            if gate not in stages or stages.index(ModuleId.M02) > stages.index(gate):
                issues.append(
                    ArchitectureIssue(
                        code="score_before_finding",
                        message=f"{pipeline.target_type} {variant} path scores before M02",
                    )
                )
            invalid_edges = tuple(
                (source, destination)
                for source, destination in zip(stages, stages[1:], strict=False)
                if (source, destination) not in RUNTIME_EDGES
            )
            if invalid_edges:
                rendered = ", ".join(
                    f"{source}->{destination}" for source, destination in invalid_edges
                )
                issues.append(
                    ArchitectureIssue(
                        code="pipeline_edge_not_registered",
                        message=(
                            f"{pipeline.target_type} {variant} path has unknown edges: {rendered}"
                        ),
                    )
                )
    taint_contracts = [contract for contract in DATA_CONTRACTS if contract.name == "TaintPath"]
    if len(taint_contracts) != 1 or not {
        ModuleId.M03,
        ModuleId.M05,
        ModuleId.M02,
        ModuleId.M04,
        ModuleId.M07,
        ModuleId.M09,
    }.issubset(
        {
            *(taint_contracts[0].producers if taint_contracts else ()),
            *(taint_contracts[0].consumers if taint_contracts else ()),
        }
    ):
        issues.append(
            ArchitectureIssue(
                code="taint_contract_split",
                message="Skill and MCP must share one complete TaintPath contract",
            )
        )
    return ArchitectureReport(issues=tuple(issues))
