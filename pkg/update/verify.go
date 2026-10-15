/* Copyright 2022 Zinc Labs Inc. and Contributors
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*     http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
 */

package update

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
)

// VerifyCosignBlob checks a detached signature made by `cosign sign-blob --key`: base64 of an ASN.1 ECDSA signature over the
// SHA-256 of the blob, verified with the PEM public key (ECDSA P-256).
func VerifyCosignBlob(pubPEM, blob []byte, sigB64 string) error {
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return errors.New("the public key is not PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return errors.New("the public key cannot be read")
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("the public key is not ECDSA")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return errors.New("the signature is not base64")
	}
	sum := sha256.Sum256(blob)
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return errors.New("the signature does not match")
	}
	return nil
}
