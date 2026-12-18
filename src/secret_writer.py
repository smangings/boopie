"""One short-lived secret-store transaction. Embedded in the console binary."""
import json
import os
import sys
from uuid import UUID


def require(condition):
    if not condition:
        raise ValueError()


def receive():
    line = sys.stdin.buffer.readline(32769)
    require(len(line) <= 32768 and line.endswith(b"\n"))
    return json.loads(line)


def resolve(store, org, project, key, action):
    rows = store.list(org).data.data
    named = [r for r in rows if r.key == key]
    require(all(r.organization_id == org and r.project_ids for r in named))
    matches = [r for r in named if project in r.project_ids]
    if action == "set":
        require(not matches)
        return None, ""
    require(action in ("rotate", "delete") and len(matches) == 1)
    row = matches[0]
    require(row.organization_id == org and row.project_ids == [project])
    item = store.get(row.id).data
    require(item.id == row.id and item.organization_id == org
            and item.key == key and item.project_id == project)
    # The SDK trims notes on update. Never silently change existing metadata.
    require(action != "rotate" or item.note == item.note.strip())
    return (item.id, item.revision_date), item.note


def transact(client, request, reply):
    org, project = UUID(request["organization"]), UUID(request["project"])
    key, action = request["name"], request["action"]
    require(client.auth().login_access_token(request.pop("token")).data.authenticated)
    scope = client.projects().get(project).data
    require(scope.id == project and scope.organization_id == org)
    store = client.secrets()
    original = resolve(store, org, project, key, action)[0]
    os.write(reply, b"P")
    require(receive() == "check")
    target, note = resolve(store, org, project, key, action)
    require(target == original)
    os.write(reply, b"R")
    # Only this final, separately authorized message can cause a write.
    value = receive()
    if action == "delete":
        require(value == "")
        results = store.delete([target[0]]).data.data
        require(len(results) == 1 and results[0].id == target[0] and not results[0].error)
    else:
        require(isinstance(value, str) and 0 < len(value.encode()) <= 4096 and "\0" not in value)
        if action == "set":
            item = store.create(org, key, value, "", [project]).data
        else:
            item = store.update(org, target[0], key, value, note, [project]).data
            require(item.id == target[0] and item.note == note)
        require(item.organization_id == org and item.project_id == project
                and item.key == key and item.value == value)
    os.write(reply, b"C")


def main():
    reply = os.dup(1)
    os.dup2(2, 1)  # SDK output, even native stdout, goes to the null device.
    from bitwarden_sdk import BitwardenClient
    from bitwarden_sdk.schemas import ClientSettings

    request = receive()
    server = request["server"]
    settings = ClientSettings(api_url=server + "/api", identity_url=server + "/identity") if server else None
    transact(BitwardenClient(settings), request, reply)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        sys.exit(1)
