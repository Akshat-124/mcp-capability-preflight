// Package auth stores local accounts and sessions for the workspace.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const (
	sessionTTL  = 7 * 24 * time.Hour
	minPassword = 12
	maxPassword = 200
	maxName     = 80
)

// ErrExists means the email is already registered.
var ErrExists = errors.New("account already exists")

// ErrBadLogin means the email or the password is wrong.
var ErrBadLogin = errors.New("email or password is wrong")

// ErrInvalid means the signup fields are not acceptable.
var ErrInvalid = errors.New("invalid account")

// User is a signed-in account. The password hash never leaves the database.
type User struct {
	ID    int64
	Email string
	Name  string
}

// Store is the local account database.
type Store struct {
	db    *sql.DB
	cost  int
	dummy []byte
}

// Open creates the database file when it is missing.
func Open(path string, cost int) (*Store, error) {
	if cost < bcrypt.MinCost {
		cost = bcrypt.DefaultCost
	}
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("dummy-not-a-password"), cost)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, cost: cost, dummy: dummy}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// CreateUser stores a new account and opens a session.
func (s *Store) CreateUser(name, email, password string) (User, string, error) {
	name = strings.TrimSpace(name)
	email = strings.ToLower(strings.TrimSpace(email))
	if name == "" || len(name) > maxName || !validEmail(email) || len(password) < minPassword || len(password) > maxPassword {
		return User{}, "", ErrInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.cost)
	if err != nil {
		return User{}, "", err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := s.db.Exec(
		`INSERT INTO users (email, name, password_hash, created_at) VALUES (?, ?, ?, ?)`,
		email, name, string(hash), now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return User{}, "", ErrExists
		}
		return User{}, "", err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return User{}, "", err
	}
	user := User{ID: id, Email: email, Name: name}
	token, err := s.startSession(user.ID)
	if err != nil {
		return User{}, "", err
	}
	return user, token, nil
}

// Login checks the password and opens a session.
// An unknown email and a wrong password return the same error.
func (s *Store) Login(email, password string) (User, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var user User
	var hash string
	err := s.db.QueryRow(
		`SELECT id, email, name, password_hash FROM users WHERE email = ?`, email,
	).Scan(&user.ID, &user.Email, &user.Name, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		// Spend the same kind of work as a real compare so a missing
		// account is not obvious from response time alone.
		bcrypt.CompareHashAndPassword(s.dummy, []byte(password))
		return User{}, "", ErrBadLogin
	}
	if err != nil {
		return User{}, "", err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return User{}, "", ErrBadLogin
	}
	token, err := s.startSession(user.ID)
	if err != nil {
		return User{}, "", err
	}
	return user, token, nil
}

// Lookup returns the user for a session token.
func (s *Store) Lookup(token string) (User, error) {
	if token == "" {
		return User{}, ErrBadLogin
	}
	var user User
	var expires string
	err := s.db.QueryRow(
		`SELECT users.id, users.email, users.name, sessions.expires_at
		 FROM sessions JOIN users ON users.id = sessions.user_id
		 WHERE sessions.token_hash = ?`, hashToken(token),
	).Scan(&user.ID, &user.Email, &user.Name, &expires)
	if err != nil {
		return User{}, ErrBadLogin
	}
	when, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil || time.Now().After(when) {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
		return User{}, ErrBadLogin
	}
	return user, nil
}

// Logout removes the session. A missing token is not an error.
func (s *Store) Logout(token string) error {
	if token == "" {
		return nil
	}
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

func (s *Store) startSession(userID int64) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().UTC().Add(sessionTTL).Format(time.RFC3339Nano)
	_, err = s.db.Exec(
		`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`,
		hashToken(token), userID, expires,
	)
	if err != nil {
		return "", err
	}
	return token, nil
}

func sqliteDSN(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return "file:" + filepath.ToSlash(abs) + "?mode=rwc&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
}

func validEmail(email string) bool {
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	return addr.Address == email && strings.Contains(email, "@")
}

func newToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("session token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewCSRF returns a form token.
func NewCSRF() (string, error) {
	return newToken()
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at TEXT NOT NULL
);
`
