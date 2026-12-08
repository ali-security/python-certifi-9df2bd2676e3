import base64
import hashlib
import os
import re
import ssl
import unittest

import certifi


# SHA-256 fingerprints of the e-Tugra root certificates that must no longer be
# trusted (CVE-2023-37920, GHSA-xqr8-7jwr-rhp7).
E_TUGRA_SHA256_FINGERPRINTS = {
    # E-Tugra Certification Authority
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    # E-Tugra Global Root CA RSA v3
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    # E-Tugra Global Root CA ECC v3
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# SHA-256 fingerprint of the GLOBALTRUST root certificate that must no longer
# be trusted (CVE-2024-39689, GHSA-248v-346w-9cwc).
GLOBALTRUST_SHA256_FINGERPRINTS = {
    # GLOBALTRUST 2020
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# SHA-256 fingerprint of the emSign root certificate that must no longer be
# trusted (CVE-2026-144304).
EMSIGN_ECC_G3_SHA256_FINGERPRINTS = {
    # emSign ECC Root CA - G3
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_bundle(self) -> None:
        pem_bodies = re.findall(
            r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
            certifi.contents(),
            re.DOTALL,
        )
        assert pem_bodies
        fingerprints = {
            hashlib.sha256(base64.b64decode("".join(body.split()))).hexdigest()
            for body in pem_bodies
        }
        assert not fingerprints & E_TUGRA_SHA256_FINGERPRINTS

    def test_e_tugra_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=certifi.where())
        ca_certs = context.get_ca_certs()
        assert ca_certs
        for cert in ca_certs:
            for rdn in cert["subject"]:
                for key, value in rdn:
                    assert "E-Tugra" not in value, cert["subject"]
                    assert "E-Tuğra" not in value, cert["subject"]

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        assert "GLOBALTRUST" not in content
        pem_bodies = re.findall(
            r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
            content,
            re.DOTALL,
        )
        assert pem_bodies
        fingerprints = {
            hashlib.sha256(base64.b64decode("".join(body.split()))).hexdigest()
            for body in pem_bodies
        }
        assert not fingerprints & GLOBALTRUST_SHA256_FINGERPRINTS

    def test_globaltrust_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=certifi.where())
        ca_certs = context.get_ca_certs()
        assert ca_certs
        for cert in ca_certs:
            for rdn in cert["subject"]:
                for key, value in rdn:
                    assert "GLOBALTRUST" not in value, cert["subject"]
                    assert "e-commerce monitoring" not in value, cert["subject"]

    def test_emsign_ecc_g3_root_not_in_bundle(self) -> None:
        content = certifi.contents()
        assert "emSign ECC Root CA - G3" not in content
        pem_bodies = re.findall(
            r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
            content,
            re.DOTALL,
        )
        assert pem_bodies
        fingerprints = {
            hashlib.sha256(base64.b64decode("".join(body.split()))).hexdigest()
            for body in pem_bodies
        }
        assert not fingerprints & EMSIGN_ECC_G3_SHA256_FINGERPRINTS

    def test_emsign_ecc_g3_root_not_trusted_by_ssl_context(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=certifi.where())
        ca_certs = context.get_ca_certs()
        assert ca_certs
        for cert in ca_certs:
            for rdn in cert["subject"]:
                for key, value in rdn:
                    assert value != "emSign ECC Root CA - G3", cert["subject"]
