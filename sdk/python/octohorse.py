"""Python SDK of the OctoHorse management API. Standard library only."""
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request


class OctoHorseError(Exception):
    def __init__(self, status, message):
        super().__init__(f"{status} {message}")
        self.status, self.message = status, message


class Client:
    def __init__(self, url, key, ca_file=None, org=None, timeout=30):
        if not url.startswith("https://"):
            raise ValueError("the management API requires https")
        self.url, self.key, self.org, self.timeout = url.rstrip("/"), key, org, timeout
        self.context = ssl.create_default_context(cafile=ca_file)

    def request(self, method, path, query=None, body=None):
        query = dict(query or {})
        if self.org:
            query["org"] = self.org
        target = self.url + "/api/v1" + path + ("?" + urllib.parse.urlencode(query) if query else "")
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        req = urllib.request.Request(target, data=body, method=method, headers={"Authorization": "Bearer " + self.key})
        try:
            with urllib.request.urlopen(req, context=self.context, timeout=self.timeout) as res:
                data = res.read()
        except urllib.error.HTTPError as e:
            try:
                message = json.load(e).get("error", e.reason)
            except ValueError:
                message = e.reason
            raise OctoHorseError(e.code, message) from None
        return json.loads(data) if data else None

    @staticmethod
    def _cluster(name):
        return "/clusters/" + urllib.parse.quote(name, safe="")

    def apply(self, cluster, document):
        """Stores a YAML or JSON configuration and returns its revision."""
        body = document.encode() if isinstance(document, str) else document
        return self.request("PUT", self._cluster(cluster) + "/config", body=body)["revision"]

    def rollback(self, cluster, revision):
        return self.request("POST", self._cluster(cluster) + "/rollback", body={"revision": revision})

    def join_token(self, cluster):
        return self.request("POST", self._cluster(cluster) + "/tokens", body={})["token"]

    def clusters(self):
        return self.request("GET", "/clusters")

    def nodes(self):
        return self.request("GET", "/nodes")

    def alerts(self):
        return self.request("GET", "/alerts")

    def analytics(self, period="1h", cluster=None):
        query = {"range": period}
        if cluster:
            query["cluster"] = cluster
        return self.request("GET", "/analytics", query)
