package model

type UserToken struct {
	IdModel
	UserId                 uint   `json:"user_id" gorm:"default:0;not null;index"`
	DeviceUuid             string `json:"device_uuid" gorm:"default:'';omitempty;"`
	DeviceId               string `json:"device_id" gorm:"default:'';omitempty;"`
	Token                  string `json:"token" gorm:"size:512;default:'';not null;index"`
	ExpiredAt              int64  `json:"expired_at" gorm:"default:0;not null;"`
	RefreshHash            string `json:"-" gorm:"size:64;default:''"`
	RefreshExpiresAt       int64  `json:"-" gorm:"default:0"`
	PreviousRefreshHash    string `json:"-" gorm:"size:64;default:''"`
	RefreshRequestHash     string `json:"-" gorm:"size:64;default:''"`
	RefreshReplay          []byte `json:"-"`
	RefreshReplayExpiresAt int64  `json:"-" gorm:"default:0"`
	TimeModel
}

type SessionTokens struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresAt        int64  `json:"expires_at"`
	RefreshExpiresAt int64  `json:"refresh_expires_at"`
	SessionId        string `json:"session_id"`
}

type UserTokenList struct {
	UserTokens []UserToken `json:"list"`
	Pagination
}
