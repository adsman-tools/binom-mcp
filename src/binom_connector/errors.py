class ConnectorError(Exception):
    """Only a fixed public code is exposed; never a provider body or raw exception."""

    def __init__(self, code, **details):
        super().__init__(code)
        self.code = code
        self.details = details

    def as_dict(self):
        return {"error": {"code": self.code, **self.details}}
