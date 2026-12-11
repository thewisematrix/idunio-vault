package httpapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/thewisematrix/idunio-vault/internal/config"
)

type accessTokenDigest struct {
	id     string
	digest [sha256.Size]byte
}

type accessTokenVerifier struct {
	tokens []accessTokenDigest
}

func newAccessTokenVerifier(accessTokens []config.AccessToken) *accessTokenVerifier {
	verifier := &accessTokenVerifier{tokens: make([]accessTokenDigest, 0, len(accessTokens))}
	for _, accessToken := range accessTokens {
		verifier.tokens = append(verifier.tokens, accessTokenDigest{id: accessToken.ID, digest: sha256.Sum256([]byte(accessToken.Token))})
	}
	return verifier
}

type authenticationFailure struct {
	code    string
	message string
}

var (
	failureAccessTokenMissing = &authenticationFailure{code: "access_token_missing", message: "send the access token as \"Authorization: Bearer <token>\""}
	failureAccessTokenInvalid = &authenticationFailure{code: "access_token_invalid", message: "the access token does not match any token configured in VAULT_ACCESS_TOKENS"}
)

func (v *accessTokenVerifier) authenticate(request *http.Request) (string, *authenticationFailure) {
	header := request.Header.Get("Authorization")
	scheme, presented, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(presented) == "" {
		return "", failureAccessTokenMissing
	}
	presentedDigest := sha256.Sum256([]byte(strings.TrimSpace(presented)))
	matchedID := ""
	for _, token := range v.tokens {
		if subtle.ConstantTimeCompare(presentedDigest[:], token.digest[:]) == 1 {
			matchedID = token.id
		}
	}
	if matchedID == "" {
		return "", failureAccessTokenInvalid
	}
	return matchedID, nil
}
