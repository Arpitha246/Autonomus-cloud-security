from pydantic import BaseModel
from typing import Optional


class SecurityFinding(BaseModel):
    resource_type: str
    resource_name: str
    issue: Optional[str] = None
    risk: str
    ml_risk: Optional[str] = None
    remediation_available: bool = False