package helper

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

func GetEnvOrDefault(key string, defaultValue string) interface{} {
	value := os.Getenv(key)
	if len(value) == 0 {
		return defaultValue
	}
	return value
}

func GetEnv(key string) string {
	godotenv.Load(".env")
	// err := godotenv.Load(".env_remote")
	// if err != nil {
	// 	log.Println("Cannot load file .env: ", err)
	// 	log.Println("use env global variable, if is docker is normal")
	// 	//panic(err)
	// }

	value := GetEnvOrDefault(key, "").(string)
	return value
}

// randomString genera una stringa casuale di n caratteri alfanumerici. Usa
// crypto/rand e non math/rand: il risultato finisce nei nomi dei file salvati
// su disco, quindi non deve essere indovinabile da chi conosce l'istante di
// creazione.
func randomString(n int) string {
	if n <= 0 {
		return ""
	}
	// base32 senza padding rende 8 caratteri ogni 5 byte.
	raw := make([]byte, (n*5+7)/8+1)
	if _, err := rand.Read(raw); err != nil {
		// crypto/rand non fallisce in condizioni normali; se accade, meglio
		// interrompere che generare nomi prevedibili.
		panic(fmt.Sprintf("generazione casuale fallita: %v", err))
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return strings.ToLower(encoded[:n])
}

// UniqueString genera una stringa univoca combinando una parte casuale con un
// timestamp, usata per i nomi degli oggetti salvati dal file manager e per le
// directory di clone del git service.
func UniqueString(randomLength int) string {
	return fmt.Sprintf("%s-%d", randomString(randomLength), time.Now().UnixNano())
}
