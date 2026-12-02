FROM python:3.12-slim

LABEL io.agentguard.command-impact-bundle="command-impact-fakes-2.1.0"

RUN python -m pip install --no-cache-dir uvicorn==0.34.3
LABEL io.agentguard.mcp-probe-bundle="mcp-http-probe-1.1.0"
RUN groupadd --system --gid 10001 agentguard \
    && useradd --system --uid 10001 --gid agentguard \
        --home-dir /home/agentguard --create-home agentguard
COPY sink/sink_server.py /opt/agentguard/sink_server.py
COPY probe/http_probe.py /opt/agentguard/http_probe.py
COPY probe/fastmcp_stdio_adapter.py /opt/agentguard/fastmcp_stdio_adapter.py
COPY probe/asgi_launcher.py /opt/agentguard/asgi_launcher.py
COPY probe/asgi_introspector.py /opt/agentguard/asgi_introspector.py
COPY probe/skill_observer.sh /opt/agentguard/skill_observer.sh
COPY probe/skill_oracle.py /opt/agentguard/oracle/skill_oracle.py
COPY probe/sitecustomize.py /opt/agentguard/oracle/sitecustomize.py
COPY probe/command_impact_runner.py /opt/agentguard/command_impact_runner.py
COPY probe/fake_command_tool.py /opt/agentguard/fake_command_tool.py
RUN mkdir -p /opt/agentguard/fakebin \
    && for tool in curl wget sh bash base64 controlled-sink; do \
        cp /opt/agentguard/fake_command_tool.py "/opt/agentguard/fakebin/$tool"; \
        chmod 0555 "/opt/agentguard/fakebin/$tool"; \
    done \
    && chmod 0555 /opt/agentguard/command_impact_runner.py

USER 10001:10001
WORKDIR /workspace
