// Comando firmar: herramienta de prueba manual. Genera (o reutiliza) una clave
// Ed25519 del tribunal, firma un documento y emite un SobreFallo JSON listo para
// enviar al gateway. Las claves se imprimen en stderr (para configurar el
// validador y la persistencia); el sobre firmado, en stdout (para el POST).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/persistencia"
)

func main() {
	documento := flag.String("doc", "RESOLUCION 042/2026: ha lugar al recurso.", "texto del documento a firmar")
	flag.Parse()

	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if h := os.Getenv("TRIBUNAL_CLAVE_PRIVADA"); h != "" {
		semilla, err := hex.DecodeString(h)
		if err != nil || len(semilla) != ed25519.SeedSize {
			fmt.Fprintln(os.Stderr, "TRIBUNAL_CLAVE_PRIVADA debe ser la semilla de 32 bytes en hex")
			os.Exit(1)
		}
		priv = ed25519.NewKeyFromSeed(semilla)
		pub = priv.Public().(ed25519.PublicKey)
	} else {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(os.Stderr, "no se pudo generar la clave:", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "# Clave del tribunal generada. Para reutilizarla y configurar los servicios:")
		fmt.Fprintf(os.Stderr, "#   $env:TRIBUNAL_CLAVE_PUBLICA=\"%x\"\n", pub)
		fmt.Fprintf(os.Stderr, "#   $env:TRIBUNAL_CLAVE_PRIVADA=\"%x\"\n", priv.Seed())
	}

	id, err := persistencia.GenerarUUIDv7()
	if err != nil {
		fmt.Fprintln(os.Stderr, "no se pudo generar el id:", err)
		os.Exit(1)
	}
	doc := []byte(*documento)
	sobre := contracts.SobreFallo{
		Nonce:                id,
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     doc,
		FirmaGrupo:           ed25519.Sign(priv, doc),
		ClavePublicaTribunal: pub,
	}
	j, err := json.Marshal(sobre)
	if err != nil {
		fmt.Fprintln(os.Stderr, "no se pudo serializar:", err)
		os.Exit(1)
	}
	fmt.Println(string(j))
}
