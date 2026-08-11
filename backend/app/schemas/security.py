from pydantic import BaseModel
from typing import Optional


class SecurityFinding(BaseModel):
    resource_type: str
    resource_name: str
    issue: Optional[str] = None
    risk: str
    remediation_available: bool = False