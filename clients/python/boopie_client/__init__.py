"""boopie clients, generated from the Smithy models.

The service clients are ``boopie_client.approval`` (the phone page) and
``boopie_client.console`` (the admin page). This package holds what both share.
"""

from ._runtime import (
    VERSION,
    FormInput,
    PageForm,
    Payload,
    ServiceError,
    TransportError,
    default_opener,
    form_fields,
    forms,
)

__all__ = [
    "VERSION",
    "FormInput",
    "PageForm",
    "Payload",
    "ServiceError",
    "TransportError",
    "default_opener",
    "form_fields",
    "forms",
]
