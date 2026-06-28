from typing import Any, Dict, List, Optional
from pydantic import BaseModel

class ToolResult(BaseModel):
    tool: str
    status: str
    target: str
    subdomains: List[str] = []
    ASN: Dict = {}
    Location: Dict = {}
    dns_records: Dict = {}
    whois_records: Dict = {}
    ports_and_services: List[Dict[str, Any]] = []
    certInfo: Dict = {}
    raw_output: Optional[str] = None