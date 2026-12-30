package service

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/lejianwen/rustdesk-api/v2/lib/jwt"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrRefreshSession = errors.New("login session expired or revoked")

func refreshDigest(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func sessionDuration(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

func newSessionTokens(ut *model.UserToken, now time.Time) (*model.SessionTokens, error) {
	if Jwt == nil || len(Jwt.Key) == 0 {
		return nil, ErrRefreshSession
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	refresh := base64.RawURLEncoding.EncodeToString(secret)
	expires := now.Add(sessionDuration(Config.App.AccessTokenExpire, time.Hour)).Unix()
	claims := struct {
		jwt.UserClaims
		SessionId uint `json:"session_id"`
	}{
		UserClaims: jwt.UserClaims{
			UserId: ut.UserId,
			RegisteredClaims: jwtlib.RegisteredClaims{
				ExpiresAt: jwtlib.NewNumericDate(time.Unix(expires, 0)),
				ID:        refreshDigest(refresh),
			},
		},
		SessionId: ut.Id,
	}
	access, err := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, claims).SignedString(Jwt.Key)
	if err != nil {
		return nil, err
	}
	return &model.SessionTokens{
		AccessToken: access, RefreshToken: refresh, ExpiresAt: expires,
		RefreshExpiresAt: now.Add(sessionDuration(Config.App.RefreshTokenExpire, 90*24*time.Hour)).Unix(),
		SessionId:        strconv.FormatUint(uint64(ut.Id), 10),
	}, nil
}

// The login row is also the refresh session: existing token deletion revokes both.
func (us *UserService) EnableRefreshSession(ut *model.UserToken) (*model.SessionTokens, error) {
	if Jwt == nil || len(Jwt.Key) == 0 {
		return nil, nil
	}
	if ut.Id == 0 {
		return nil, ErrRefreshSession
	}
	pair, err := newSessionTokens(ut, time.Now())
	if err != nil {
		return nil, err
	}
	result := DB.Model(&model.UserToken{}).Where("id = ? AND token = ?", ut.Id, ut.Token).Updates(map[string]interface{}{
		"token": pair.AccessToken, "expired_at": pair.ExpiresAt,
		"refresh_hash": refreshDigest(pair.RefreshToken), "refresh_expires_at": pair.RefreshExpiresAt,
	})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, ErrRefreshSession
	}
	ut.Token, ut.ExpiredAt = pair.AccessToken, pair.ExpiresAt
	return pair, nil
}

func refreshCipher() (cipher.AEAD, error) {
	if Jwt == nil || len(Jwt.Key) == 0 {
		return nil, ErrRefreshSession
	}
	key := sha256.Sum256(append([]byte("rustdesk-refresh-replay-v1:"), Jwt.Key...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealRefresh(pair *model.SessionTokens) ([]byte, error) {
	aead, err := refreshCipher()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(pair)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, data, []byte(pair.SessionId)), nil
}

func openRefresh(data []byte, id uint) (*model.SessionTokens, error) {
	aead, err := refreshCipher()
	if err != nil || len(data) < aead.NonceSize() {
		return nil, ErrRefreshSession
	}
	plain, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte(strconv.FormatUint(uint64(id), 10)))
	if err != nil {
		return nil, ErrRefreshSession
	}
	pair := &model.SessionTokens{}
	if err = json.Unmarshal(plain, pair); err != nil {
		return nil, ErrRefreshSession
	}
	return pair, nil
}

func (us *UserService) RefreshSession(id uint, refresh, requestId string) (*model.SessionTokens, error) {
	if id == 0 || len(refresh) < 32 || len(refresh) > 256 || len(requestId) < 16 || len(requestId) > 128 {
		return nil, ErrRefreshSession
	}
	hash, requestHash := refreshDigest(refresh), refreshDigest(requestId)
	var pair *model.SessionTokens
	err := DB.Transaction(func(tx *gorm.DB) error {
		ut := &model.UserToken{}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(ut, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrRefreshSession
			}
			return err
		}
		u := &model.User{}
		if err := tx.First(u, ut.UserId).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrRefreshSession
			}
			return err
		}
		now := time.Now()
		if !us.CheckUserEnable(u) || ut.RefreshExpiresAt <= now.Unix() || ut.RefreshHash == "" {
			return ErrRefreshSession
		}
		if hash != ut.RefreshHash {
			if hash != ut.PreviousRefreshHash || requestHash != ut.RefreshRequestHash || ut.RefreshReplayExpiresAt <= now.Unix() {
				return ErrRefreshSession
			}
			var err error
			pair, err = openRefresh(ut.RefreshReplay, ut.Id)
			return err
		}
		var err error
		pair, err = newSessionTokens(ut, now)
		if err != nil {
			return err
		}
		replay, err := sealRefresh(pair)
		if err != nil {
			return err
		}
		result := tx.Model(ut).Where("refresh_hash = ?", hash).Updates(map[string]interface{}{
			"token": pair.AccessToken, "expired_at": pair.ExpiresAt,
			"refresh_hash": refreshDigest(pair.RefreshToken), "refresh_expires_at": pair.RefreshExpiresAt,
			"previous_refresh_hash": hash, "refresh_request_hash": requestHash, "refresh_replay": replay,
			"refresh_replay_expires_at": now.Add(sessionDuration(Config.App.RefreshRetryWindow, 30*time.Second)).Unix(),
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return fmt.Errorf("refresh session changed: %w", ErrRefreshSession)
		}
		return nil
	})
	return pair, err
}

func (us *UserService) RevokeRefreshSession(id uint, refresh string) error {
	if id == 0 || len(refresh) < 32 || len(refresh) > 256 {
		return nil
	}
	hash := refreshDigest(refresh)
	return DB.Where("id = ? AND (refresh_hash = ? OR (previous_refresh_hash = ? AND refresh_replay_expires_at > ?))",
		id, hash, hash, time.Now().Unix()).Delete(&model.UserToken{}).Error
}
