# Image signature verification failed (cosign)

`cosign verify` reports that an image has no valid signature, or the signature does not match the expected identity. KubeSearch AI raises a high-severity alert for this.

## Diagnose
1. Re-run the check: `cosign verify --key <public-key> <image>@<digest>` (key-based) or `cosign verify --certificate-identity <identity> --certificate-oidc-issuer <issuer> <image>@<digest>` (keyless).
2. Read the error: `no matching signatures` (never signed, or signed under another key), `signature verification failed`, `certificate identity mismatch`, `MANIFEST_UNKNOWN`.
3. Check you are verifying the digest you actually run: `kubectl -n <ns> get pod <pod> -o jsonpath='{.status.containerStatuses[*].imageID}'`. A tag can move; a digest cannot.

## Likely causes
- The build pipeline did not sign this image or signed a different digest (a rebuilt tag).
- The wrong public key or identity is being used for verification.
- The signing key was rotated and old images were not re-signed.
- A tampered or substituted image. Treat this as possible until ruled out.

## Fix
- Find the pipeline run that produced the digest and confirm it signed it. Re-sign from a trusted pipeline, not from a workstation.
- Deploy by digest, never by mutable tag, and enforce verification at admission (a policy controller) once signatures are reliable.
- If the digest cannot be traced to a trusted build, do not run it: roll back to the last verified digest.

## Escalate
Treat an unexplained signature failure on a production image as a supply-chain incident: preserve the image digest and registry audit logs.
