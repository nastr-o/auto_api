"""Pydantic request schemas for the Reddit API."""
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)
    otp: Optional[str] = None
    totp_secret: Optional[str] = None


class CookieLoginRequest(BaseModel):
    reddit_session: Optional[str] = Field(
        None,
        description="Value of the reddit_session cookie from a logged-in browser session",
    )
    cookies: Optional[list[dict[str, Any]]] = Field(
        None,
        description="Full browser cookie JSON export (e.g. Cookie-Editor array)",
    )
    cookie_header: Optional[str] = Field(
        None,
        description="Raw HTTP Cookie header string (e.g. 'reddit_session=...; token_v2=...')",
    )


class OAuthExchangeRequest(BaseModel):
    code: str = Field(..., min_length=1, description="Authorization code from Reddit OAuth redirect")
    redirect_uri: Optional[str] = None


class OAuthSignInRequest(BaseModel):
    """Sign this gateway into a Reddit account, like signing into a patched Infinity."""

    refresh_token: str = Field(
        ...,
        min_length=1,
        description="Refresh token from Infinity/Reddit, or a code=/access= handoff value",
    )


class VoteRequest(BaseModel):
    fullname: str = Field(..., description="Reddit fullname, e.g. t3_abc123 or t1_xyz")
    direction: Literal[1, 0, -1] = Field(..., description="1=up, 0=clear, -1=down")


class FullNameRequest(BaseModel):
    fullname: str = Field(..., description="Reddit fullname of post or comment")


class CommentRequest(BaseModel):
    parent: str = Field(..., description="Fullname of post (t3_) or comment (t1_)")
    text: str = Field(..., min_length=1)


class SubmitRequest(BaseModel):
    subreddit: str
    title: str = Field(..., min_length=1, max_length=300)
    text: Optional[str] = Field(None, description="Self-post markdown body")
    url: Optional[str] = Field(None, description="Link-post URL")
    nsfw: bool = False
    spoiler: bool = False


class SubscribeRequest(BaseModel):
    subreddit: str
    action: Literal["sub", "unsub"] = "sub"


class EditTextRequest(BaseModel):
    text: str = Field(..., min_length=1)


class EditFullnameRequest(BaseModel):
    fullname: str
    text: str = Field(..., min_length=1)


class MessageRequest(BaseModel):
    to: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1)
    text: str = Field(..., min_length=1)


class RawActRequest(BaseModel):
    path: str
    data: dict[str, Any] = Field(default_factory=dict)
