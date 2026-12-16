from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Optional
import logging

from helpers import xui
from helpers.deps import CurrentUser

logger = logging.getLogger("srapi.xray")
router = APIRouter(prefix="/api/xray")


class XuiLoginRequest(BaseModel):
    username: str
    password: str


class XrayClientCreate(BaseModel):
    email: str
    totalGB: Optional[int] = 0
    expiryTime: Optional[int] = 0
    limitIp: Optional[int] = 0
    limitHwid: Optional[int] = 0
    comment: Optional[str] = ""
    enable: bool = True
    flow: Optional[str] = ""
    inboundIds: list[int]


class XrayClientUpdate(BaseModel):
    email: Optional[str] = None
    totalGB: Optional[int] = None
    expiryTime: Optional[int] = None
    limitIp: Optional[int] = None
    limitHwid: Optional[int] = None
    comment: Optional[str] = None
    enable: Optional[bool] = None
    flow: Optional[str] = None


class XrayClientInbounds(BaseModel):
    inboundIds: list[int]


def _login_required(e):
    return JSONResponse(
        status_code=403,
        content={"detail": str(e), "login_required": True},
    )


def _call(fn):
    try:
        return fn()
    except xui.XuiLoginRequired as e:
        return _login_required(e)
    except xui.XuiLoginFailed as e:
        raise HTTPException(status_code=400, detail=str(e))
    except xui.XuiError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.post("/login")
def xray_login(data: XuiLoginRequest, user: CurrentUser):
    def run():
        xui.login_and_store(data.username, data.password)
        logger.info("3x-ui credentials updated by %s", user)
        return {"status": "ok"}
    return _call(run)


@router.get("/clients")
def list_xray_clients(user: CurrentUser):
    return _call(xui.get_clients)


@router.post("/clients")
def create_xray_client(data: XrayClientCreate, user: CurrentUser):
    email = data.email.strip()
    if not email:
        raise HTTPException(status_code=400, detail="Email is required")
    if not data.inboundIds:
        raise HTTPException(status_code=400, detail="Select at least one inbound")
    payload = data.model_dump(exclude={"inboundIds"})
    payload["email"] = email
    result = _call(lambda: xui.create_client(payload, data.inboundIds))
    logger.info("Xray client created: %s by %s", email, user)
    return {"status": "created", "email": email, "result": result}


@router.put("/clients/{email}")
def update_xray_client(email: str, data: XrayClientUpdate, user: CurrentUser):
    payload = data.model_dump(exclude_unset=True)
    if "email" in payload:
        payload["email"] = (payload["email"] or "").strip()
        if not payload["email"]:
            raise HTTPException(status_code=400, detail="Email is required")
    result = _call(lambda: xui.update_client(email, payload))
    logger.info("Xray client updated: %s by %s", email, user)
    return {"status": "updated", "email": email, "result": result}


@router.delete("/clients/{email}")
def delete_xray_client(email: str, user: CurrentUser):
    result = _call(lambda: xui.delete_client(email))
    logger.info("Xray client deleted: %s by %s", email, user)
    return {"status": "deleted", "email": email, "result": result}


@router.post("/clients/{email}/enable")
def enable_xray_client(email: str, user: CurrentUser):
    result = _call(lambda: xui.set_client_enabled(email, True))
    logger.info("Xray client enabled: %s by %s", email, user)
    return {"status": "enabled", "email": email, "result": result}


@router.post("/clients/{email}/disable")
def disable_xray_client(email: str, user: CurrentUser):
    result = _call(lambda: xui.set_client_enabled(email, False))
    logger.info("Xray client disabled: %s by %s", email, user)
    return {"status": "disabled", "email": email, "result": result}


@router.post("/clients/{email}/reset")
def reset_xray_client(email: str, user: CurrentUser):
    result = _call(lambda: xui.reset_client_traffic(email))
    logger.info("Xray client traffic reset: %s by %s", email, user)
    return {"status": "reset", "email": email, "result": result}


@router.post("/clients/{email}/inbounds")
def update_xray_client_inbounds(email: str, data: XrayClientInbounds, user: CurrentUser):
    result = _call(lambda: xui.update_client_inbounds(email, data.inboundIds))
    logger.info("Xray client inbounds updated: %s by %s", email, user)
    return {"status": "updated", "email": email, "result": result}


@router.get("/clients/{email}/links")
def xray_client_links(email: str, user: CurrentUser):
    return _call(lambda: {"links": xui.get_client_links(email)})
