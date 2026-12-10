package escher

import (
	"encoding/json"
	"errors"
	"maps"
)

// KeyDB looks up the API secret that belongs to an access key id.
type KeyDB interface {
	GetSecret(accessKeyId string) (string, error)
}

type keyDB map[string]string

// NewKeyDB creates a KeyDB from an access key id -> secret map.
func NewKeyDB(keys map[string]string) KeyDB {
	db := keyDB{}
	maps.Copy(db, keys)
	return db
}

// KeyDBFromJSON creates a KeyDB from a key pool JSON:
// [{"keyId": "my_key_v1", "secret": "..."}, ...]
// When an id appears more than once, the last secret wins.
func KeyDBFromJSON(keyPool string) (KeyDB, error) {
	var entries []struct {
		KeyId  string `json:"keyId"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(keyPool), &entries); err != nil {
		return nil, err
	}
	db := keyDB{}
	for _, entry := range entries {
		db[entry.KeyId] = entry.Secret
	}
	return db, nil
}

func (db keyDB) GetSecret(accessKeyId string) (string, error) {
	secret, ok := db[accessKeyId]
	if !ok {
		return "", errors.New("Invalid API key")
	}
	return secret, nil
}
