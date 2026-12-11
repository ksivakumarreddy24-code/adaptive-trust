
from ipaddress import ip_address
from starlette.requests import Request


def get_request_context(request: Request) -> dict:
    """
    Collect basic request information.

    The direct client connection is used for IP detection.
    Forwarded headers are not trusted by default.
    """

    client_ip = None

    if request.client is not None:
        candidate_ip = request.client.host

        try:
            client_ip = str(ip_address(candidate_ip))
        except ValueError:
            client_ip = None

    user_agent = request.headers.get("user-agent", "")[:1000]

    return {
        "client_ip": client_ip,
        "user_agent": user_agent,
    }
