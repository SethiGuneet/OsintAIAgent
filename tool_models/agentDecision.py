from pydantic import BaseModel
from typing import Any

class AgentDecision(BaseModel):
    thought: str
    tool: str
    params: dict
    expected_value: str
    confidence: float


class DecisionLog(BaseModel):
    step: int
    timestamp: str
    thought: str
    tool: str
    params: dict[str, Any]
    expected_value: str
    confidence: float


class InvestigationState(BaseModel):
    objective: str
    discovered_subdomains: list[str] = []
    discovered_ips: list[str] = []
    completed_tools: list[str] = []
    findings: list[dict] = []
    reasoning_history: list[DecisionLog] = []


class FindingAnalysis(BaseModel):
    summary: str
    new_assets: list[str]
    intelligence_value: str
    recommended_next_focus: str