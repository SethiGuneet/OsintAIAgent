from langchain_ollama import ChatOllama
from datetime import datetime

from tool_models.agentDecision import (
    AgentDecision,
    InvestigationState,
    DecisionLog
)
from logger import Logger
from tools import (
    TOOL_MAP
)
from reporter import Reporter
import json


llm = ChatOllama(
    model="qwen2.5:3b",
    temperature=0
)

reporter = Reporter()
logger = Logger("scan.log.json")

planner = llm.with_structured_output(
    AgentDecision
)


SYSTEM_PROMPT = """
You are an autonomous OSINT investigation planner.

Your role is to act as the reasoning engine of an OSINT agent.

You do not execute tools.

Your responsibility is to:

- Analyze investigation state
- Determine what is known
- Determine what is missing
- Select the best next tool
- Analyze findings
- Continue investigation until meaningful intelligence gain stops

Rules:

- Use the minimum number of tools required.
- Every tool execution must have a purpose.
- Avoid repeating the same tool against the same target.
- Use discovered assets as new investigation targets.
- Think step-by-step.
- Only finish when no meaningful intelligence remains to be collected.

Return a valid AgentDecision object.

Available Tools:

- subfinder
- dnsdumpster
- censys
- ssl_certificate_search
- finish

You MUST choose one of the above tool names.

Never invent tool names.

Never use tools that are not listed.

If no tool is appropriate, choose "finish".

Tool Input Rules:

- subfinder accepts a single domain.
- dnsdumpster accepts a single domain.
- ssl_certificate_search accepts a single hostname or domain.
- censys accepts a single domain, hostname, or IP.

Never pass a list of targets to a tool.

If multiple targets exist, select the highest-value target and investigate it first.

Termination Rules:

When no available tool is expected to provide meaningful additional intelligence,
set:

tool = "finish"

params = {}

expected_value = "Investigation complete"

Never write natural language in the tool field.

The tool field MUST contain either:

- subfinder
- dnsdumpster
- ssl_search
- censys
- finish

If no tool is required, use "finish".
"""


def build_prompt(state: InvestigationState) -> str:

    return f"""
{SYSTEM_PROMPT}

Current Investigation State:

Objective:
{state.objective}

Known Subdomains:
{json.dumps(state.discovered_subdomains, indent=2)}

Known IP Addresses:
{json.dumps(state.discovered_ips, indent=2)}

Completed Tools:
{json.dumps(state.completed_tools, indent=2)}

Recent Findings:
{json.dumps(state.findings[-10:], indent=2)}

Determine the next investigative action.
"""


def update_state(
    state: InvestigationState,
    tool_name: str,
    result
):

    state.completed_tools.append(tool_name)

    state.findings.append(
        {
            "tool": tool_name,
            "result": result.model_dump()
            if hasattr(result, "model_dump")
            else str(result)
        }
    )

    findings = getattr(result, "findings", {})


    if "subdomains" in findings:

        for subdomain in findings["subdomains"]:

            if subdomain not in state.discovered_subdomains:

                state.discovered_subdomains.append(
                    subdomain
                )

    if "ip_addresses" in findings:

        for ip in findings["ip_addresses"]:

            if ip not in state.discovered_ips:

                state.discovered_ips.append(
                    ip
                )


def run_scan(target: str):

    state = InvestigationState(
        objective=f"Perform OSINT scan on {target}"
    )

    MAX_STEPS = 20

    print("\nStarting scan...\n")

    for step in range(MAX_STEPS):

        print(f"\n\nSTEP {step+1}")

        prompt = build_prompt(state)

        decision = planner.invoke(prompt)

        decision_log = DecisionLog(
            step=step,
            timestamp=datetime.now().isoformat(),
            thought=decision.thought,
            tool=decision.tool,
            params=decision.params,
            expected_value=decision.expected_value,
            confidence=decision.confidence
        )

        state.reasoning_history.append(decision_log)

        logger = Logger("scan.log.json")

        logger.log({
            "event": "planner_decision",
            "step": step,
            "thought": decision.thought,
            "tool": decision.tool,
            "params": decision.params,
            "expected_value": decision.expected_value,
            "confidence": decision.confidence
        })

        print("\nDecision:")
        print(decision)


        if decision.tool.lower() == "finish":

            print("\nScan Complete")
            break

        if decision.tool not in TOOL_MAP:

            print(
                f"\nUnknown tool: {decision.tool}"
            )
            print("\nTerminating scan")
            break

        tool = TOOL_MAP[decision.tool]

        print(
            f"\nExecuting Tool: {decision.tool}"
        )

        print(
            f"Parameters: {decision.params}"
        )

        try:
            logger.log({
                "type": "tool_call",
                "tool": decision.tool,
                "params": decision.params
            })

            tool_params = decision.params

            if "domain" in tool_params:
                tool_params = {"target": tool_params["domain"]}

            elif "domain_or_ip" in tool_params:
                tool_params = {"target": tool_params["domain_or_ip"]}

            elif "hostname" in tool_params:
                tool_params = {"target": tool_params["hostname"]}

            elif "hostname_or_ip" in tool_params:
                tool_params = {"target": tool_params["hostname_or_ip"]}

            elif "subdomain" in tool_params:
                tool_params = {"target": tool_params["subdomain"]}

            elif "ip" in tool_params:
                tool_params = {"target": tool_params["ip"]}

            elif "query" in tool_params:
                tool_params = {"target": tool_params["query"]}

            result = tool.invoke(
                tool_params
            )

            logger.log({
                "type": "tool_result",
                "tool": decision.tool,
                "result": logger.safe_json(
                    result.model_dump()
                )
            })

            update_state(
                state,
                decision.tool,
                result
            )

            logger.log({
                "type": "state_snapshot",
                "data": state.model_dump()
            })

        except Exception as e:

            print(
                f"\nTool Error: {e}"
            )

            state.findings.append(
                {
                    "tool": decision.tool,
                    "error": str(e)
                }
            )

    reporter.generate_and_save(
        objective=state.objective,
        findings=state.findings,
        reasoning_history=state.reasoning_history
    )
    print("\nScan Finished and Report Generated\n")


while True:

    user_input = input(
        "\nOSINT Prompt > "
    )

    logger.log({
    "type": "user_input",
    "data": user_input
    })

    if user_input.lower() in [
        "quit",
        "exit"
    ]:
        break

    run_scan(user_input)