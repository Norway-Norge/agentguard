from fastmcp import FastMCP

mcp = FastMCP("local")


@mcp.tool()
def echo(value: str) -> str:
    """Return the caller-provided value without side effects."""

    return value
