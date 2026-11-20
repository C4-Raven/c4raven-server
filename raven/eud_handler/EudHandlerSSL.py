"""A TLS streaming connection (port 8089): the handshake runs here, in the forked child."""

import ssl
import traceback

from raven import cert_revocation
from raven.eud_handler.EudHandler import EudHandler


def handshake_failure_reason(e) -> str:
    """One readable reason for a failed handshake (scanners, plain HTTP, no client cert, ...)."""
    if isinstance(e, ssl.SSLCertVerificationError) and getattr(e, "verify_message", None):
        return f"{e.reason}: {e.verify_message}"
    if isinstance(e, ssl.SSLError) and getattr(e, "reason", None):
        return e.reason
    return f"{type(e).__name__}: {e}"


class EudHandlerSSL(EudHandler):
    is_ssl = True

    def setup(self):
        super().setup()
        ip = self._client_ip()

        try:
            self.request.settimeout(10)
            self.request.do_handshake()
            self.request.settimeout(None)
        except OSError as e:
            self.logger.warning(f"TLS handshake with {ip} failed: {handshake_failure_reason(e)}")
            self.close_connection()
            return

        try:
            cert = self.request.getpeercert()
            self.cert_serial = cert_revocation.normalize_serial(cert["serialNumber"])
            if cert_revocation.is_revoked(self.app.config.get("RAVEN_CA_FOLDER"), self.cert_serial):
                self.logger.warning(f"Refused revoked certificate {self.cert_serial} from {ip}")
                self.close_connection()
                return

            self.request_cert_control_queue()

            for rdn in cert.get("subject", ()):
                for key, value in rdn:
                    if key != "commonName":
                        continue
                    self.common_name = value
                    with self.app.app_context():
                        self.user = self.app.security.datastore.find_user(username=self.common_name)
                        self.handle_auth("")
        except Exception as e:
            self.logger.error(f"Failed to set up the connection from {ip}: {type(e).__name__}: {e}")
            self.logger.error(traceback.format_exc())
            self.close_connection()
