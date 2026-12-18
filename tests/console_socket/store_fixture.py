"""Exercise the embedded helper unchanged, with an in-memory SDK fixture."""
import os
import sys
from types import SimpleNamespace as Row
from uuid import UUID

assert sys.argv[1:4] == ["-I", "-B", "-c"]
org, first, second = (UUID(int=i) for i in range(1, 4))


def item(number, name, projects):
    return Row(id=UUID(int=number), key=name, organization_id=org, project_ids=projects,
               project_id=projects[0], note="preserve this note", revision_date=1)


class Client:
    def __init__(self, settings):
        assert settings is None
        self.items = [item(4, "EXISTING", [first]), item(5, "EXISTING", [second]),
                      item(6, "SHARED", [first, second]), item(7, "DUP", [first]),
                      item(8, "DUP", [first]), item(9, "CHANGED", [first]),
                      item(10, "PARTIAL", [first])]

    def auth(self):
        return self

    def login_access_token(self, token):
        assert token == "writer-token-sentinel"
        assert token not in str(sys.argv) + str(os.environ)
        os.write(1, token.encode())
        os.write(2, token.encode())
        return Row(data=Row(authenticated=True))

    def projects(self):
        return self

    def secrets(self):
        return self

    def list(self, organization):
        assert org == organization
        return Row(data=Row(data=self.items))

    def get(self, ident):
        if ident in (first, second):
            self.project = ident
            return Row(data=Row(id=ident, organization_id=org))
        row = next(r for r in self.items if r.id == ident)
        if row.key == "CHANGED":
            row.revision_date += 1
        return Row(data=row)

    def create(self, organization, key, value, note, projects):
        assert organization == org and projects == [first] and not note
        assert value == "write-value-sentinel\n" and value.strip() not in str(sys.argv) + str(os.environ)
        if key == "ECHO":
            os.write(1, value.encode())
            os.write(2, value.encode())
            raise RuntimeError(value)
        assert key == "NEW"
        row = item(11, key, projects)
        row.value = value
        return Row(data=row)

    def update(self, organization, ident, key, value, note, projects):
        assert organization == org and key == "EXISTING" and note == "preserve this note"
        assert projects == [self.project] and value == "write-value-sentinel\n"
        assert ident == UUID(int=4 if self.project == first else 5)
        row = self.get(ident).data
        row.value = value
        return Row(data=row)

    def delete(self, ids):
        assert ids in ([UUID(int=4)], [UUID(int=10)])
        error = "writer-token-sentinel" if ids[0].int == 10 else None
        return Row(data=Row(data=[Row(id=ids[0], error=error)]))


sys.modules["bitwarden_sdk"] = Row(BitwardenClient=Client)
sys.modules["bitwarden_sdk.schemas"] = Row(ClientSettings=Row)
exec(sys.argv[4], {"__name__": "__main__"})
