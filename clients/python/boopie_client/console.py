"""Page-safe adapter for the generated console client."""

from boopie_console import models
from boopie_console.client import ConsoleService

from ._runtime import BadRequest, ClientBase, Forbidden, InternalError, NotFound, page_routes

__all__ = ["ConsoleServiceClient", "BadRequest", "Forbidden", "InternalError", "NotFound"]


class ConsoleServiceClient(ClientBase, ConsoleService):
    _routes = page_routes(models)
