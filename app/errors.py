"""Structured exception hierarchy for Reddit and API errors."""


class RedditAPIError(Exception):
    """Base error mapped cleanly to an HTTP response."""

    def __init__(
        self,
        status_code: int,
        message: str,
        upstream_status: int | None = None,
        retry_after: float | None = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.upstream_status = upstream_status
        self.retry_after = retry_after


class AuthenticationError(RedditAPIError):
    def __init__(self, message: str, upstream_status: int | None = None):
        super().__init__(401, message, upstream_status=upstream_status)


class PermissionDeniedError(RedditAPIError):
    def __init__(self, message: str, upstream_status: int | None = None):
        super().__init__(403, message, upstream_status=upstream_status)


class RedditRouteBlockedError(PermissionDeniedError):
    """Raised when Reddit returns a 403 HTML block with no WWW-Authenticate header."""

    def __init__(self, message: str = "Reddit blocked this endpoint with an HTML 403 response"):
        super().__init__(message, upstream_status=403)


class NotFoundError(RedditAPIError):
    def __init__(self, message: str, upstream_status: int | None = None):
        super().__init__(404, message, upstream_status=upstream_status)


class RedditUnavailableError(NotFoundError):
    """A post/comment exists but Reddit hides it (private, banned, quarantined).

    Patcheddit's ``RedditInfoResponsePatch.isUnavailablePost`` treats a 403 JSON body with one of
    these reasons as "missing", so aggregated lookups keep going instead of aborting.
    """

    def __init__(self, message: str = "Reddit resource is private, banned, or quarantined"):
        super().__init__(message, upstream_status=403)


class ValidationError(RedditAPIError):
    def __init__(self, message: str):
        super().__init__(422, message)


class RateLimitError(RedditAPIError):
    def __init__(
        self,
        message: str = "Rate limit exceeded",
        upstream_status: int | None = 429,
        retry_after: float | None = None,
    ):
        super().__init__(
            429,
            message,
            upstream_status=upstream_status,
            retry_after=retry_after,
        )


class UpstreamError(RedditAPIError):
    def __init__(self, message: str, upstream_status: int | None = None):
        super().__init__(502, message, upstream_status=upstream_status)


class ServiceUnavailableError(RedditAPIError):
    def __init__(self, message: str):
        super().__init__(503, message)
