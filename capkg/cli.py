import argparse, sys, json
from capkg import CertificateAuthority, decode_cert_pem, encode_cert_pem, canonicalize_tbs, verify_certificate

def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def cmd_init(args):
    ca = CertificateAuthority.create(name=args.name, bits=args.bits)
    if args.private:
        write_text(args.private, ca.export_private_pem())
        print(f"Private key saved: {args.private}")
    else:
        print(ca.export_private_pem())
    if args.public:
        write_text(args.public, ca.export_public_pem())
        print(f"Public key saved:  {args.public}")
    else:
        print(ca.export_public_pem())

def cmd_issue(args):
    ca = CertificateAuthority.from_private_pem(name=args.name, priv_pem=read_text(args.ca_private))
    cert_pem = ca.issue_certificate(subject_name=args.subject, subject_public_encrypt_pem=read_text(args.subject_public), days_valid=args.days)
    if args.output:
        write_text(args.output, cert_pem)
        print(f"Certificate written: {args.output}")
    else:
        print(cert_pem)

def cmd_verify(args):
    ca_pub = read_text(args.ca_public)
    cert = decode_cert_pem(read_text(args.certificate))
    ok = verify_certificate(cert, ca_pub)
    print("OK" if ok else "FAIL"); sys.exit(0 if ok else 2)

def cmd_revoke(args):
    ca = CertificateAuthority.from_private_pem(name=args.name, priv_pem=read_text(args.ca_private))
    cert = decode_cert_pem(read_text(args.certificate))
    serial = cert["tbs"]["serial"]
    ca.revoke(serial)
    if args.crl:
        with open(args.crl, "w", encoding="utf-8") as f:
            json.dump(sorted(list(ca.crl)), f)
        print(f"Revoked serial {serial}. CRL saved: {args.crl}")
    else:
        print(f"Revoked serial {serial}.")

def cmd_show(args):
    cert = decode_cert_pem(read_text(args.certificate))
    print(json.dumps(cert, indent=2))

def main():
    parser = argparse.ArgumentParser(prog="cactl", description="Educational RSA CA (JSON-signed certs with RSA-PSS).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-ca", help="Create a new CA keypair")
    p_init.add_argument("--name", required=True, help="CA name (issuer)")
    p_init.add_argument("--bits", type=int, default=2048, help="RSA key size")
    p_init.add_argument("--private", help="Output file for CA private key PEM")
    p_init.add_argument("--public", help="Output file for CA public key PEM")
    p_init.set_defaults(func=cmd_init)

    p_issue = sub.add_parser("issue", help="Issue a certificate for a subject public key")
    p_issue.add_argument("--name", required=True, help="CA name (issuer)")
    p_issue.add_argument("--ca-private", required=True, help="CA private key PEM path")
    p_issue.add_argument("--subject", required=True, help="Subject common name")
    p_issue.add_argument("--subject-public", required=True, help="Subject public key PEM path")
    p_issue.add_argument("--days", type=int, default=365, help="Validity in days")
    p_issue.add_argument("--output", help="Output certificate path")
    p_issue.set_defaults(func=cmd_issue)

    p_verify = sub.add_parser("verify", help="Verify a certificate with CA public key")
    p_verify.add_argument("--ca-public", required=True, help="CA public key PEM path")
    p_verify.add_argument("--certificate", required=True, help="Certificate PEM path")
    p_verify.set_defaults(func=cmd_verify)

    p_revoke = sub.add_parser("revoke", help="Revoke a certificate by serial")
    p_revoke.add_argument("--name", required=True, help="CA name (for consistency)")
    p_revoke.add_argument("--ca-private", required=True, help="CA private key PEM path")
    p_revoke.add_argument("--certificate", required=True, help="Certificate PEM path")
    p_revoke.add_argument("--crl", help="Output CRL JSON path (optional)")
    p_revoke.set_defaults(func=cmd_revoke)

    p_show = sub.add_parser("show", help="Pretty-print a certificate JSON")
    p_show.add_argument("--certificate", required=True, help="Certificate PEM path")
    p_show.set_defaults(func=cmd_show)

    args = parser.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
