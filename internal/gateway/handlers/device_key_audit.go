package handlers

import (
	"encoding/base64"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth/mfa"
)

// deviceKeyAuditDetails records the signed statement that authorized the request, when a phone's device key signed
// it: the statement's exact bytes, the signature and the key, so anyone can check the signature from the audit log
// alone, after the key is gone.
func deviceKeyAuditDetails(c *gin.Context) map[string]string {
	value, ok := c.Get(mfa.DeviceKeyStatementKey)
	if !ok {
		return nil
	}
	verified, ok := value.(*mfa.VerifiedDeviceKeyStatement)
	if !ok || verified == nil {
		return nil
	}
	return map[string]string{
		"mfa_method":          "device_key",
		"device_key":          verified.Key.PublicID,
		"device_key_label":    verified.Key.Label,
		"device_key_public":   base64.StdEncoding.EncodeToString(verified.Key.PublicKey),
		"signed_statement":    string(verified.Statement),
		"statement_signature": base64.StdEncoding.EncodeToString(verified.Signature),
		"signature_algorithm": "ECDSA P-256 SHA-256 (ASN.1 DER)",
	}
}
