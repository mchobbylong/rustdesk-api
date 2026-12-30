package service

import (
	"bytes"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/config"
	"github.com/lejianwen/rustdesk-api/v2/lib/jwt"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func refreshFixture(t *testing.T) (*UserService, *model.User, *model.UserToken) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "sessions.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err = db.AutoMigrate(&model.User{}, &model.UserToken{}); err != nil {
		t.Fatal(err)
	}
	oldDB, oldConfig, oldJwt := DB, Config, Jwt
	DB, Config = db, &config.Config{}
	Jwt = jwt.NewJwt("test-only-refresh-signing-key", 24*time.Hour)
	t.Cleanup(func() {
		DB, Config, Jwt = oldDB, oldConfig, oldJwt
		sqlDB.Close()
	})
	admin := false
	u := &model.User{Username: "refresh-test", Status: model.COMMON_STATUS_ENABLE, IsAdmin: &admin}
	if err = db.Create(u).Error; err != nil {
		t.Fatal(err)
	}
	ut := &model.UserToken{UserId: u.Id, Token: "legacy-token", DeviceUuid: "test-device", ExpiredAt: time.Now().Add(time.Hour).Unix()}
	if err = db.Create(ut).Error; err != nil {
		t.Fatal(err)
	}
	return &UserService{}, u, ut
}

func TestRefreshSurvivesAccessExpiryAndBoundsReplay(t *testing.T) {
	us, _, ut := refreshFixture(t)
	Config.App.AccessTokenExpire = time.Second
	first, err := us.EnableRefreshSession(ut)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(time.Unix(first.ExpiresAt, 0)) + 50*time.Millisecond)
	if _, err := Jwt.ParseToken(first.AccessToken); err == nil {
		t.Fatal("access JWT should have expired")
	}
	if err := DB.Model(ut).Update("refresh_expires_at", time.Now().Add(time.Minute).Unix()).Error; err != nil {
		t.Fatal(err)
	}
	request := "same-persisted-refresh-request"
	second, err := us.RefreshSession(ut.Id, first.RefreshToken, request)
	if err != nil {
		t.Fatal(err)
	}
	if second.SessionId != first.SessionId || second.RefreshToken == first.RefreshToken || second.AccessToken == first.AccessToken {
		t.Fatal("refresh should preserve the login session and rotate both credentials")
	}
	if second.RefreshExpiresAt < time.Now().Add(90*24*time.Hour).Unix()-2 {
		t.Fatal("successful refresh should roll expiry forward by 90 days")
	}
	if _, err := Jwt.ParseToken(second.AccessToken); err != nil {
		t.Fatal("new JWT should be usable")
	}
	retry, err := us.RefreshSession(ut.Id, first.RefreshToken, request)
	if err != nil || *retry != *second {
		t.Fatal("a lost response must be recoverable using the same request ID")
	}
	if _, err = us.RefreshSession(ut.Id, first.RefreshToken, "a-different-refresh-request"); !errors.Is(err, ErrRefreshSession) {
		t.Fatal("the old credential must not rotate through another request")
	}
	stored := &model.UserToken{}
	if err = DB.First(stored, ut.Id).Error; err != nil {
		t.Fatal(err)
	}
	if stored.RefreshHash == second.RefreshToken || bytes.Contains(stored.RefreshReplay, []byte(second.RefreshToken)) {
		t.Fatal("refresh credentials must not be stored as plaintext")
	}
	if err = DB.Model(stored).Update("refresh_replay_expires_at", time.Now().Unix()-1).Error; err != nil {
		t.Fatal(err)
	}
	if _, err = us.RefreshSession(ut.Id, first.RefreshToken, request); !errors.Is(err, ErrRefreshSession) {
		t.Fatal("the replay window must expire")
	}
}

func TestRefreshStopsAfterRevocationOrInactivity(t *testing.T) {
	for _, action := range []string{"logout", "admin", "password", "device", "disabled", "inactive"} {
		t.Run(action, func(t *testing.T) {
			us, u, ut := refreshFixture(t)
			pair, err := us.EnableRefreshSession(ut)
			if err != nil {
				t.Fatal(err)
			}
			switch action {
			case "logout":
				err = us.RevokeRefreshSession(ut.Id, pair.RefreshToken)
			case "admin":
				err = us.DeleteToken(ut)
			case "password":
				err = us.UpdatePassword(u, "test-only-new-password")
			case "device":
				err = us.FlushTokenByUuid(ut.DeviceUuid)
			case "disabled":
				u.Status = model.COMMON_STATUS_DISABLED
				err = us.Update(u)
				if err == nil {
					u.Status = model.COMMON_STATUS_ENABLE
					err = us.Update(u)
				}
			case "inactive":
				err = DB.Model(ut).Update("refresh_expires_at", time.Now().Unix()-1).Error
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = us.RefreshSession(ut.Id, pair.RefreshToken, "revocation-test-request"); !errors.Is(err, ErrRefreshSession) {
				t.Fatal("session should require a new login")
			}
		})
	}
}

func TestConcurrentRefreshReturnsOneRotation(t *testing.T) {
	us, _, ut := refreshFixture(t)
	pair, err := us.EnableRefreshSession(ut)
	if err != nil {
		t.Fatal(err)
	}
	const count = 6
	results := make(chan *model.SessionTokens, count)
	errors := make(chan error, count)
	var tasks sync.WaitGroup
	for i := 0; i < count; i++ {
		tasks.Add(1)
		go func() {
			defer tasks.Done()
			result, err := us.RefreshSession(ut.Id, pair.RefreshToken, "one-shared-refresh-request")
			results <- result
			errors <- err
		}()
	}
	tasks.Wait()
	close(results)
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	var expected *model.SessionTokens
	for result := range results {
		if expected == nil {
			expected = result
		} else if *result != *expected {
			t.Fatal("concurrent requests must receive the same rotated credentials")
		}
	}
}
