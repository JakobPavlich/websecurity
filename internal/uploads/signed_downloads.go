package uploads

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

const signedDownloadTTL = 5 * time.Minute

func CreateSignedDownloadPath(signingKey [32]byte, fileID int64, now time.Time) string {
	expires := now.Unix() + int64(signedDownloadTTL.Seconds())
	signature := signDownload(signingKey, fileID, expires)
	return fmt.Sprintf("/files/%d/signed-download?expires=%d&signature=%s", fileID, expires, signature)
}

func VerifySignedDownload(signingKey [32]byte, fileID int64, expiresValue, signature string, now time.Time) bool {
	expires, err := strconv.Atoi(expiresValue)
	if err != nil {
		return false
	}
	expectedSignature := signDownload(signingKey, fileID, int64(expires))
	expectedSignatureBytes, err := hex.DecodeString(expectedSignature)
	if err != nil {
		return false
	}
	signatureBytes, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	if int64(expires) <= now.Unix() || subtle.ConstantTimeCompare(expectedSignatureBytes, signatureBytes) != 1 {
		return false
	}
	return true
}

func signDownload(signingKey [32]byte, fileID, expires int64) string {
	mac := hmac.New(sha256.New, signingKey[:])
	fmt.Fprintf(mac, "GET\n/files/%d/signed-download\n%d", fileID, expires)
	signature := hex.EncodeToString(mac.Sum(nil))
	return signature
}
