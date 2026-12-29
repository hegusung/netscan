import importlib.util
import sys
import types
import unittest
from unittest.mock import patch


class ADCSExtractionTests(unittest.TestCase):
    def _install_common_adcs_stubs(self):
        impacket = types.ModuleType("impacket")
        ldap = types.ModuleType("impacket.ldap")
        ldaptypes = types.ModuleType("impacket.ldap.ldaptypes")
        ldaptypes.LDAP_SID = object
        access = types.ModuleType("lib.adscan.accesscontrol")
        access.parse_sd = lambda *args: (_ for _ in ()).throw(KeyError("missing sd"))
        access.process_sid = lambda *args: None
        ou = types.ModuleType("lib.adscan.ou")
        ou.OU = object
        gpo = types.ModuleType("lib.adscan.gpo")
        gpo.GPO = object
        lib = types.ModuleType("lib")
        adscan = types.ModuleType("lib.adscan")
        return {
            "impacket": impacket,
            "impacket.ldap": ldap,
            "impacket.ldap.ldaptypes": ldaptypes,
            "lib": lib,
            "lib.adscan": adscan,
            "lib.adscan.accesscontrol": access,
            "lib.adscan.ou": ou,
            "lib.adscan.gpo": gpo,
        }

    def _load_template(self):
        modules = self._install_common_adcs_stubs()
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "certificate_template_under_test",
                "scripts/lib/adscan/certificate_template.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def _load_ca(self):
        modules = self._install_common_adcs_stubs()
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "ca_under_test", "scripts/lib/adscan/ca.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        module.x509.load_der_x509_certificate = lambda value: object()
        module.get_basic_constraints = lambda cert: (False, 0)
        return module

    def _load_enrollment_service(self):
        modules = self._install_common_adcs_stubs()
        smbscan = types.ModuleType("lib.smbscan")
        smb = types.ModuleType("lib.smbscan.smb")
        smb.SMBScan = object
        smbconnection = types.ModuleType("impacket.smbconnection")
        smbconnection.SMBConnection = object
        smbconnection.SessionError = type("SessionError", (Exception,), {})
        dcerpc = types.ModuleType("impacket.dcerpc")
        dcerpc_v5 = types.ModuleType("impacket.dcerpc.v5")
        transport = types.ModuleType("impacket.dcerpc.v5.transport")
        rrp = types.ModuleType("impacket.dcerpc.v5.rrp")
        rpcrt = types.ModuleType("impacket.dcerpc.v5.rpcrt")
        rpcrt.DCERPCException = type("DCERPCException", (Exception,), {})
        modules.update({
            "lib.smbscan": smbscan,
            "lib.smbscan.smb": smb,
            "impacket.smbconnection": smbconnection,
            "impacket.dcerpc": dcerpc,
            "impacket.dcerpc.v5": dcerpc_v5,
            "impacket.dcerpc.v5.transport": transport,
            "impacket.dcerpc.v5.rrp": rrp,
            "impacket.dcerpc.v5.rpcrt": rpcrt,
        })
        with patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location(
                "enrollment_service_under_test",
                "scripts/lib/adscan/enrollment_service.py",
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        module.x509.load_der_x509_certificate = lambda value: object()
        module.get_basic_constraints = lambda cert: (False, 0)
        return module

    class LDAP:
        def dn_to_domain(self, dn):
            return "example.local"

        def parse_guid(self, value):
            return "GUID"

    def test_certificate_template_keeps_ra_policy_distinct_and_defaults_optional_fields(self):
        module = self._load_template()
        attr = {
            "distinguishedName": "CN=User,CN=Certificate Templates,DC=example,DC=local",
            "name": "User",
            "objectGUID": b"guid",
            "msPKI-RA-Application-Policies": ["RA-POLICY"],
            "msPKI-Certificate-Application-Policy": ["CERT-POLICY"],
        }

        template = module.CertificateTemplate(self.LDAP(), attr, {})
        data = template.to_json()

        self.assertEqual(data["applicationpolicies"], ["RA-POLICY"])
        self.assertEqual(data["certificateapplicationpolicy"], ["CERT-POLICY"])
        self.assertEqual(data["displayname"], "")
        self.assertEqual(data["oid"], "")
        self.assertEqual(data["validityperiod"], "0 seconds")
        self.assertEqual(data["renewalperiod"], "0 seconds")

    def test_ca_preserves_all_certificate_metadata(self):
        module = self._load_ca()
        attr = {
            "distinguishedName": "CN=CA,CN=Certification Authorities,DC=example,DC=local",
            "name": "CA",
            "objectGUID": b"guid",
            "cACertificate": [b"cert-one", b"cert-two"],
        }

        ca = module.CA(self.LDAP(), attr, {})

        self.assertEqual(len(ca.certthumbprints), 2)
        self.assertEqual(ca.cert_name, ca.certthumbprints)
        self.assertEqual(ca.cert_chain, ca.certthumbprints)

    def test_enrollment_service_defaults_missing_fields(self):
        module = self._load_enrollment_service()
        module.EnrollmentService.get_smb_registry = lambda self, ldap: (
            "registry failure", "registry failure", "registry failure"
        )
        attr = {
            "distinguishedName": "CN=CA,CN=Enrollment Services,DC=example,DC=local",
            "name": "CA",
            "objectGUID": b"guid",
        }

        service = module.EnrollmentService(self.LDAP(), attr, {})
        data = service.to_json()

        self.assertEqual(data["dnshostname"], "")
        self.assertEqual(data["certthumbprints"], [])
        self.assertEqual(data["certificate_templates"], [])
        self.assertEqual(data["flags"], [])

    def test_enrollment_service_preserves_all_certificate_metadata(self):
        module = self._load_enrollment_service()
        module.EnrollmentService.get_smb_registry = lambda self, ldap: (
            "registry failure", "registry failure", "registry failure"
        )
        attr = {
            "distinguishedName": "CN=CA,CN=Enrollment Services,DC=example,DC=local",
            "name": "CA",
            "objectGUID": b"guid",
            "dNSHostName": "ca.example.local",
            "cACertificate": [b"cert-one", b"cert-two"],
            "flags": 0,
            "certificateTemplates": [],
        }

        service = module.EnrollmentService(self.LDAP(), attr, {})

        self.assertEqual(len(service.certthumbprints), 2)
        self.assertEqual(service.cert_name, service.certthumbprints)
        self.assertEqual(service.cert_chain, service.certthumbprints)


if __name__ == "__main__":
    unittest.main()
