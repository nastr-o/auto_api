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


class NotFoundError(RedditAPIError):
    def __init__(self, message: str, upstream_status: int | None = None):
        super().__init__(404, message, upstream_status=upstream_status)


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
