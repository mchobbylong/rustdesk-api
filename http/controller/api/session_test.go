package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/config"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/middleware"
	apiResponse "github.com/lejianwen/rustdesk-api/v2/http/response/api"
	"github.com/lejianwen/rustdesk-api/v2/lib/jwt"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestSessionHTTPRefreshAfterJWTExpiryAndLogout(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "sessions.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()
	if err = db.AutoMigrate(&model.User{}, &model.UserToken{}); err != nil {
		t.Fatal(err)
	}
	oldDB, oldConfig, oldJWT, oldServices, oldGlobalJWT := service.DB, service.Config, service.Jwt, service.AllService, global.Jwt
	t.Cleanup(func() {
		service.DB, service.Config, service.Jwt, service.AllService, global.Jwt = oldDB, oldConfig, oldJWT, oldServices, oldGlobalJWT
	})
	service.DB, service.Config = db, &config.Config{}
	service.Config.App.AccessTokenExpire = time.Second
	service.Jwt = jwt.NewJwt("http-test-only-key", time.Hour)
	global.Jwt = service.Jwt
	service.AllService = &service.Service{UserService: &service.UserService{}}
	admin := false
	user := &model.User{Username: "http-session-test", Status: model.COMMON_STATUS_ENABLE, IsAdmin: &admin}
	if err = db.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	login := &model.UserToken{UserId: user.Id, Token: "legacy", ExpiredAt: time.Now().Add(time.Hour).Unix()}
	if err = db.Create(login).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.POST("/login-test", func(c *gin.Context) {
		pair, ok := LoginSession(c, login)
		if ok {
			c.JSON(200, apiResponse.LoginRes{SessionTokens: pair, AccessToken: login.Token, Type: "access_token"})
		}
	})
	router.POST("/api/session/refresh", (&Session{}).Refresh)
	router.POST("/api/session/logout", (&Session{}).Logout)
	router.GET("/api/user/info", middleware.RustAuth(), func(c *gin.Context) { c.JSON(200, gin.H{"name": user.Username}) })
	call := func(path string, body any, token, capability string) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(data))
		if path == "/api/user/info" {
			request.Method = http.MethodGet
		}
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		request.Header.Set("X-RustDesk-Session", capability)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	legacy := call("/login-test", nil, "", "")
	if bytes.Contains(legacy.Body.Bytes(), []byte("refresh_token")) {
		t.Fatal("legacy clients must retain their response shape")
	}
	response := call("/login-test", nil, "", "refresh-v1")
	var first model.SessionTokens
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &first) != nil || first.RefreshToken == "" || first.AccessToken != login.Token {
		t.Fatal("opt-in login must include a usable token pair")
	}
	time.Sleep(time.Until(time.Unix(first.ExpiresAt, 0)) + 50*time.Millisecond)
	if call("/api/user/info", nil, first.AccessToken, "").Code != 401 {
		t.Fatal("old JWT must expire")
	}
	body := refreshRequest{SessionId: first.SessionId, RefreshToken: first.RefreshToken, RequestId: "http-refresh-request-id"}
	response = call("/api/session/refresh", body, "", "")
	var next model.SessionTokens
	if response.Code != 200 || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &next) != nil {
		t.Fatal("refresh endpoint must work without a valid access JWT and prohibit caching")
	}
	if call("/api/user/info", nil, next.AccessToken, "").Code != 200 {
		t.Fatal("new token must pass the existing RustAuth middleware")
	}
	body.RefreshToken = next.RefreshToken
	if call("/api/session/logout", body, "", "").Code != 204 {
		t.Fatal("refresh credentials must support logout")
	}
	if call("/api/user/info", nil, next.AccessToken, "").Code != 401 || call("/api/session/refresh", body, "", "").Code != 401 {
		t.Fatal("logout must revoke both credentials")
	}
}
