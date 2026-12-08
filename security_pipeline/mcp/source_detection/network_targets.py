"""Static helpers that distinguish URL authority control from path/query data."""

from __future__ import annotations

import ast


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _components(node: ast.AST) -> tuple[ast.AST, ...]:
    if isinstance(node, ast.JoinedStr):
        return tuple(node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return (*_components(node.left), *_components(node.right))
    return (node,)


def parameter_controls_authority(node: ast.AST, parameters: set[str]) -> bool:
    """Return true only when a parameter can affect scheme/host/port.

    Dynamic values appearing after the first path, query, or fragment separator do not
    constitute SSRF authority control. Unknown expressions remain conservative.
    """

    if not (_names(node) & parameters):
        return False
    if isinstance(node, ast.Name):
        return True
    authority_open = True
    for component in _components(node):
        if isinstance(component, ast.Constant) and isinstance(component.value, str):
            text = component.value
            if "://" in text:
                text = text.rsplit("://", 1)[1]
                authority_open = True
            if authority_open and any(separator in text for separator in ("/", "?", "#")):
                authority_open = False
            continue
        expression = component.value if isinstance(component, ast.FormattedValue) else component
        if _names(expression) & parameters:
            return authority_open
    return True


__all__ = ["parameter_controls_authority"]
