package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/service"
)

type Session struct{}

type refreshRequest struct {
	SessionId    string `json:"session_id"`
	RefreshToken string `json:"refresh_token"`
	RequestId    string `json:"request_id"`
}

func sessionHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
}

func LoginSession(c *gin.Context, ut *model.UserToken) (*model.SessionTokens, bool) {
	sessionHeaders(c)
	if c.GetHeader("X-RustDesk-Session") != "refresh-v1" {
		return nil, true
	}
	pair, err := service.AllService.UserService.EnableRefreshSession(ut)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Unable to create login session"})
		return nil, false
	}
	return pair, true
}

func readRefresh(c *gin.Context) (*refreshRequest, uint, bool) {
	sessionHeaders(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2048)
	request := &refreshRequest{}
	if c.ShouldBindJSON(request) != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid session request"})
		return nil, 0, false
	}
	id, err := strconv.ParseUint(request.SessionId, 10, strconv.IntSize)
	if err != nil || id == 0 {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid session request"})
		return nil, 0, false
	}
	return request, uint(id), true
}

func (*Session) Refresh(c *gin.Context) {
	request, id, ok := readRefresh(c)
	if !ok {
		return
	}
	pair, err := service.AllService.UserService.RefreshSession(id, request.RefreshToken, request.RequestId)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, service.ErrRefreshSession) {
			status = http.StatusUnauthorized
		}
		c.AbortWithStatusJSON(status, gin.H{"error": "Unable to refresh login session"})
		return
	}
	c.JSON(http.StatusOK, pair)
}

func (*Session) Logout(c *gin.Context) {
	request, id, ok := readRefresh(c)
	if !ok {
		return
	}
	if err := service.AllService.UserService.RevokeRefreshSession(id, request.RefreshToken); err != nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Unable to end login session"})
		return
	}
	c.Status(http.StatusNoContent)
}
