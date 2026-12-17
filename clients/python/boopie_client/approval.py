"""Page-safe adapter for the generated approval client."""

from boopie_approval import models
from boopie_approval.client import ApprovalService

from ._runtime import BadRequest, ClientBase, Forbidden, InternalError, NotFound, page_routes

__all__ = ["ApprovalServiceClient", "BadRequest", "Forbidden", "InternalError", "NotFound"]


class ApprovalServiceClient(ClientBase, ApprovalService):
    _routes = page_routes(models)
