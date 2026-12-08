from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from agentshield.agentguard.security_pipeline.common.enums import AnalysisOutcomeStatus, TargetType
from agentshield.agentguard.security_pipeline.input_context import (
    InputContextService,
    InputPolicy,
    InputRejected,
    InputRejectionReason,
    InputResolver,
)
from agentshield.agentguard.security_pipeline.input_context.hashing import (
    file_sha256,
    host_filesystem_path,
    stable_directory_hash,
)
from agentshield.agentguard.security_pipeline.input_context.safety import path_within_root


def _zip(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return path


def test_directory_hash_ignores_temporary_root_and_file_creation_order(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "a.txt").write_text("A")
    (first / "b.txt").write_text("B")
    (second / "b.txt").write_text("B")
    (second / "a.txt").write_text("A")
    assert stable_directory_hash(first) == stable_directory_hash(second)


@pytest.mark.skipif(os.name != "nt", reason="Win32 extended paths are Windows-specific")
def test_directory_hash_reads_files_beyond_win32_max_path(tmp_path: Path) -> None:
    root = tmp_path / ("artifact-" + "a" * 80)
    root.mkdir()
    logical_file = root / ("wheel-" + "b" * 140 + ".whl")
    content = b"long-path-wheel"
    host_filesystem_path(logical_file).write_bytes(content)

    assert len(str(logical_file)) > 260
    assert file_sha256(logical_file) == hashlib.sha256(content).hexdigest()
    assert stable_directory_hash(root)


def test_archives_with_different_entry_order_have_same_target_hash(tmp_path: Path) -> None:
    one = _zip(
        tmp_path / "one.zip",
        [("SKILL.md", b"---\nname: x\ndescription: x\n---\n"), ("code.py", b"x=1\n")],
    )
    two = _zip(
        tmp_path / "two.zip",
        [("code.py", b"x=1\n"), ("SKILL.md", b"---\nname: x\ndescription: x\n---\n")],
    )
    resolver = InputResolver()
    first = resolver.resolve_local(one, tmp_path / "tasks-one", rule_config_version="1")
    second = resolver.resolve_local(two, tmp_path / "tasks-two", rule_config_version="1")
    assert first.target_type is TargetType.SKILL
    assert first.target_hash == second.target_hash
    assert first.source_reference != second.source_reference


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("../escape.py", InputRejectionReason.PATH_TRAVERSAL),
        ("/absolute.py", InputRejectionReason.ABSOLUTE_PATH),
        ("C:\\host.txt", InputRejectionReason.ABSOLUTE_PATH),
    ],
)
def test_zip_slip_and_absolute_entries_are_rejected(
    tmp_path: Path, name: str, reason: InputRejectionReason
) -> None:
    archive = _zip(tmp_path / "unsafe.zip", [(name, b"x")])
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(
            archive,
            tmp_path / "tasks",
            target_type=TargetType.MCP_SOURCE,
            rule_config_version="1",
        )
    assert raised.value.reason is reason
    assert not (tmp_path / "escape.py").exists()


def test_zip_symbolic_link_is_rejected(tmp_path: Path) -> None:
    archive_path = tmp_path / "link.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        entry = zipfile.ZipInfo("outside-link")
        entry.create_system = 3
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(entry, "../host")
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(
            archive_path,
            tmp_path / "tasks",
            target_type=TargetType.MCP_SOURCE,
            rule_config_version="1",
        )
    assert raised.value.reason is InputRejectionReason.SYMLINK_NOT_ALLOWED


def test_tar_symbolic_link_is_rejected(tmp_path: Path) -> None:
    archive_path = tmp_path / "link.tar"
    with tarfile.open(archive_path, "w") as archive:
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../host"
        archive.addfile(link)
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(
            archive_path,
            tmp_path / "tasks",
            target_type=TargetType.MCP_SOURCE,
            rule_config_version="1",
        )
    assert raised.value.reason is InputRejectionReason.SYMLINK_NOT_ALLOWED


def test_regular_tar_is_supported(tmp_path: Path) -> None:
    archive_path = tmp_path / "source.tar.gz"
    content = b"from mcp.server import Server\n"
    with tarfile.open(archive_path, "w:gz") as archive:
        entry = tarfile.TarInfo("server.py")
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    resolved = InputResolver().resolve_local(
        archive_path,
        tmp_path / "tasks",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="1",
    )
    assert resolved.target_type is TargetType.MCP_SOURCE


@pytest.mark.parametrize(
    ("policy", "entries", "reason"),
    [
        (
            InputPolicy(max_file_count=1),
            [("a.py", b"a"), ("b.py", b"b")],
            InputRejectionReason.FILE_COUNT_LIMIT,
        ),
        (
            InputPolicy(max_file_size=1),
            [("a.py", b"ab")],
            InputRejectionReason.FILE_SIZE_LIMIT,
        ),
        (
            InputPolicy(max_total_size=2),
            [("a.py", b"ab"), ("b.py", b"c")],
            InputRejectionReason.TOTAL_SIZE_LIMIT,
        ),
        (
            InputPolicy(max_directory_depth=2),
            [("a/b/c.py", b"x")],
            InputRejectionReason.DIRECTORY_DEPTH_LIMIT,
        ),
    ],
)
def test_input_limits_stop_before_analysis(
    tmp_path: Path,
    policy: InputPolicy,
    entries: list[tuple[str, bytes]],
    reason: InputRejectionReason,
) -> None:
    archive = _zip(tmp_path / "large.zip", entries)
    with pytest.raises(InputRejected) as raised:
        InputResolver(policy).resolve_local(
            archive,
            tmp_path / "tasks",
            target_type=TargetType.MCP_SOURCE,
            rule_config_version="1",
        )
    assert raised.value.reason is reason


def test_duplicate_normalized_archive_paths_are_rejected(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "duplicate.zip", [("A.py", b"a"), ("a.py", b"b")])
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(
            archive,
            tmp_path / "tasks",
            target_type=TargetType.MCP_SOURCE,
            rule_config_version="1",
        )
    assert raised.value.reason is InputRejectionReason.DUPLICATE_PATH


def test_unsupported_input_has_explicit_reason(tmp_path: Path) -> None:
    source = tmp_path / "input.bin"
    source.write_bytes(b"x")
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(source, tmp_path / "tasks", rule_config_version="1")
    assert raised.value.reason is InputRejectionReason.UNSUPPORTED_INPUT


def test_noncanonical_skill_descriptor_requires_explicit_skill_type(tmp_path: Path) -> None:
    source = tmp_path / "helper.md"
    source.write_text("# Helper\n", encoding="utf-8")
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(source, tmp_path / "tasks", rule_config_version="1")
    assert raised.value.reason is InputRejectionReason.UNSUPPORTED_INPUT


def test_ambiguous_manifestless_skill_directory_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "skill"
    source.mkdir()
    (source / "one.md").write_text("# One\n", encoding="utf-8")
    (source / "two.md").write_text("# Two\n", encoding="utf-8")
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(
            source,
            tmp_path / "tasks",
            target_type=TargetType.SKILL,
            rule_config_version="1",
        )
    assert raised.value.reason is InputRejectionReason.UNSUPPORTED_INPUT


def test_generated_yaml_manifest_respects_input_limits(tmp_path: Path) -> None:
    source = tmp_path / "skill.yaml"
    source.write_text("name: helper\n", encoding="utf-8")
    with pytest.raises(InputRejected) as raised:
        InputResolver(InputPolicy(max_file_count=1)).resolve_local(
            source,
            tmp_path / "tasks",
            target_type=TargetType.SKILL,
            rule_config_version="1",
        )
    assert raised.value.reason is InputRejectionReason.FILE_COUNT_LIMIT


def test_unsupported_archive_has_explicit_reason(tmp_path: Path) -> None:
    source = tmp_path / "input.7z"
    source.write_bytes(b"x")
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(source, tmp_path / "tasks", rule_config_version="1")
    assert raised.value.reason is InputRejectionReason.UNSUPPORTED_ARCHIVE


def test_input_preparation_result_never_reports_rejected_archive_as_safe(
    tmp_path: Path,
) -> None:
    source = tmp_path / "input.7z"
    source.write_bytes(b"x")

    result = InputContextService().prepare_local_result(
        source,
        tmp_path / "tasks",
        rule_config_version="1",
    )

    assert result.status is AnalysisOutcomeStatus.INVALID_ARCHIVE
    assert result.context is None
    assert result.rejection_reason is InputRejectionReason.UNSUPPORTED_ARCHIVE


def test_scanner_path_cannot_leave_task_root(tmp_path: Path) -> None:
    root = tmp_path / "task"
    root.mkdir()
    (root / "inside.txt").write_text("inside")
    assert path_within_root(root, "inside.txt").read_text() == "inside"
    with pytest.raises(InputRejected) as raised:
        path_within_root(root, "../host.txt")
    assert raised.value.reason is InputRejectionReason.PATH_TRAVERSAL


@pytest.mark.skipif(os.name == "nt", reason="creating symlinks is not reliable on Windows CI")
def test_local_input_symlink_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "link").symlink_to(tmp_path / "host")
    with pytest.raises(InputRejected) as raised:
        InputResolver().resolve_local(
            source,
            tmp_path / "tasks",
            target_type=TargetType.MCP_SOURCE,
            rule_config_version="1",
        )
    assert raised.value.reason is InputRejectionReason.SYMLINK_NOT_ALLOWED
