// Servidor de autenticação do Colaí.
//
// Responsabilidade única: contas (cadastro, login, sessão) e,
// no futuro, ajudar aparelhos a se acharem pela internet.
// Mensagens e arquivos NÃO passam por aqui: vão direto entre
// aparelhos, criptografados.
//
// Sem dependências externas: só a biblioteca padrão do Go.
// Dados em um arquivo JSON (trocar por Postgres quando crescer).
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type User struct {
	Name      string `json:"name"`
	Email     string `json:"email"`
	Salt      string `json:"salt"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
}

type Session struct {
	Email     string `json:"email"`
	ExpiresAt int64  `json:"expires_at"`
}

type Store struct {
	mu       sync.Mutex
	path     string
	Users    map[string]*User    `json:"users"`
	Sessions map[string]*Session `json:"sessions"` // chave: hash do token
}

func (s *Store) load() {
	data, err := os.ReadFile(s.path)
	if err == nil {
		_ = json.Unmarshal(data, s)
	}
	if s.Users == nil {
		s.Users = map[string]*User{}
	}
	if s.Sessions == nil {
		s.Sessions = map[string]*Session{}
	}
}

func (s *Store) save() {
	data, _ := json.MarshalIndent(s, "", "  ")
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, s.path)
	}
}

// PBKDF2-HMAC-SHA256 (210 mil iterações, igual ao app).
func pbkdf2(password, salt []byte, iterations, keyLen int) []byte {
	hLen := sha256.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16),
			byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type authRequest struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func main() {
	path := os.Getenv("COLAI_DATA")
	if path == "" {
		path = "colai-auth.json"
	}
	store := &Store{path: path}
	store.load()

	newSession := func(email string) string {
		token := randomHex(32)
		store.Sessions[hashToken(token)] = &Session{
			Email:     email,
			ExpiresAt: time.Now().Add(30 * 24 * time.Hour).Unix(),
		}
		store.save()
		return token
	}

	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})

	http.HandleFunc("/auth/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, 405, "método não permitido")
			return
		}
		var req authRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			fail(w, 400, "dados inválidos")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Email = strings.ToLower(strings.TrimSpace(req.Email))
		if len(req.Name) < 2 || !strings.Contains(req.Email, "@") {
			fail(w, 400, "nome ou e-mail inválido")
			return
		}
		if len(req.Password) < 8 {
			fail(w, 400, "a senha precisa ter pelo menos 8 caracteres")
			return
		}
		store.mu.Lock()
		defer store.mu.Unlock()
		if _, exists := store.Users[req.Email]; exists {
			fail(w, 409, "este e-mail já tem conta. Use Entrar.")
			return
		}
		salt := randomHex(16)
		saltBytes, _ := hex.DecodeString(salt)
		hash := pbkdf2([]byte(req.Password), saltBytes, 210000, 32)
		store.Users[req.Email] = &User{
			Name: req.Name, Email: req.Email, Salt: salt,
			Hash:      hex.EncodeToString(hash),
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		token := newSession(req.Email)
		writeJSON(w, 201, map[string]string{
			"token": token, "name": req.Name, "email": req.Email,
		})
	})

	http.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, 405, "método não permitido")
			return
		}
		var req authRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			fail(w, 400, "dados inválidos")
			return
		}
		req.Email = strings.ToLower(strings.TrimSpace(req.Email))
		store.mu.Lock()
		defer store.mu.Unlock()
		user, exists := store.Users[req.Email]
		if !exists {
			fail(w, 401, "e-mail ou senha incorretos")
			return
		}
		saltBytes, _ := hex.DecodeString(user.Salt)
		hash := pbkdf2([]byte(req.Password), saltBytes, 210000, 32)
		stored, _ := hex.DecodeString(user.Hash)
		if !hmac.Equal(hash, stored) {
			fail(w, 401, "e-mail ou senha incorretos")
			return
		}
		token := newSession(req.Email)
		writeJSON(w, 200, map[string]string{
			"token": token, "name": user.Name, "email": user.Email,
		})
	})

	http.HandleFunc("/auth/me", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		store.mu.Lock()
		defer store.mu.Unlock()
		session, exists := store.Sessions[hashToken(token)]
		if !exists || session.ExpiresAt < time.Now().Unix() {
			fail(w, 401, "sessão inválida ou expirada")
			return
		}
		user := store.Users[session.Email]
		writeJSON(w, 200, map[string]string{
			"name": user.Name, "email": user.Email,
		})
	})

	addr := os.Getenv("COLAI_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("Colaí auth ouvindo em %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
