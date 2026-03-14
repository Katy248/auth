package auth

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
)

type Session struct {
	ID          uuid.UUID `json:"id"`
	UserID      uuid.UUID `json:"userId"`
	Email       string    `json:"email"`
	UserBlocked bool      `json:"userBlocked"`
	Permissions []string  `json:"permissions"`
}

func (m *Middleware) getSession(sessionID uuid.UUID) (*Session, error) {

	sessionJSON, err := m.redis.Get(context.TODO(), sessionID.String()).Result()
	if err != nil {
		return nil, err
	}

	var session Session
	err = json.Unmarshal([]byte(sessionJSON), &session)
	if err != nil {
		return nil, err
	}

	return &session, nil
}
