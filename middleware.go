package auth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"charm.land/log/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/spf13/viper"
)

var sessionKey = "session-" + uuid.New().String()

const AuthorizationHeader = "Authorization"

var (
	ErrArmenUsedBearer = errors.New("someone (Armen) included 'Bearer ' in token header")
	ErrNoAuthheader    = fmt.Errorf("header %q not specified", AuthorizationHeader)
)

// DefaultMiddleware returns a new Middleware with the default Redis configuration from viper.
//
// It uses the following viper configuration keys:
//
//   - redis-address string
//   - redis-password string
//   - redis-db int
//   - security-key string
//
// For quickest setup use:
//
// ```
// DefaultMiddleware(viper.Sub())
// ```
func DefaultMiddleware(viper *viper.Viper) *Middleware {
	return NewMiddleware(&MiddlewareConfig{
		&redis.Options{
			Addr:     viper.GetString("redis-address"),
			Password: viper.GetString("redis-password"),
			DB:       viper.GetInt("redis-db"),
		},
		func(token *jwt.Token) (any, error) {

			switch token.Method {
			case jwt.SigningMethodHS256:
				fallthrough
			case jwt.SigningMethodHS384:
				fallthrough
			case jwt.SigningMethodHS512:
				return []byte(viper.GetString("security-key")), nil
			default:
				return nil, fmt.Errorf("unsupported signing method: %s", token.Method.Alg())
			}
		},
	})
}

type MiddlewareConfig struct {
	Redis           *redis.Options
	SecurityKeyFunc jwt.Keyfunc
}

func NewMiddleware(config *MiddlewareConfig) *Middleware {
	redisClient := redis.NewClient(config.Redis)
	return &Middleware{redisClient, config.SecurityKeyFunc}
}

type Middleware struct {
	redis   *redis.Client
	keyFunc jwt.Keyfunc
}

func (m *Middleware) WithAuthentication(ctx *gin.Context) {
	header := ctx.GetHeader(AuthorizationHeader)

	if header == "" {
		err := fmt.Errorf("bad token specified: %s", ErrNoAuthheader)
		log.Error("No authorization header", "error", err)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": err})
		return
	}

	if strings.Contains(header, "Bearer") {
		err := fmt.Errorf("bad token specified: %s", ErrArmenUsedBearer)
		log.Error("Армен, заебал, пиши авторизацию сам, а не ИИшкой", "error", ErrArmenUsedBearer)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": err, "armensMessage": "stop it"})
		return
	}

	token, err := jwt.ParseWithClaims(header, &jwt.RegisteredClaims{}, m.keyFunc)
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			log.Error("JWT expired", "error", err)
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": "token expired"})
			return
		}
		log.Error("Failed parse JWT", "error", err)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": "bad credentials"})
		return
	}
	if !token.Valid {
		log.Error("Invalid JWT", "error", err)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": "bad credentials"})
		return
	}
	sessionIDstr := token.Claims.(*jwt.RegisteredClaims).ID

	sessionID, err := uuid.Parse(sessionIDstr)
	if err != nil {
		log.Error("Failed parse session ID", "error", err)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": "bad credentials"})
		return
	}

	session, err := m.getSession(sessionID)
	if err != nil {
		log.Error("Failed get session", "error", err)
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"details": "bad credentials"})
		return
	}

	if session.UserBlocked {
		ctx.AbortWithStatusJSON(http.StatusNotFound, gin.H{"details": "session blocked"})
	}

	ctx.Set(sessionKey, session)

}

func GetSession(ctx *gin.Context) *Session {
	session, ok := ctx.Get(sessionKey)
	if !ok {
		panic(fmt.Errorf("session not found (key %q), probably not authenticated", sessionKey))
	}
	return session.(*Session)
}
