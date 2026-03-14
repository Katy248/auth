package auth

import (
	"fmt"

	"github.com/spf13/viper"
)

var config *viper.Viper

func init() {
	config = viper.New()
}

func getSecurityKey() ([]byte, error) {
	key := config.GetString("security-key")
	if key == "" {
		return nil, fmt.Errorf("security key not set")
	}
	return []byte(key), nil
}

func SetupSecurityKey(key string) {
	config.Set("security-key", key)
}
