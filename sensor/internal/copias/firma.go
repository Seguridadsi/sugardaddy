// SPDX-License-Identifier: AGPL-3.0-only

package copias

// La firma de las copias (auditoría 2026-11-27, V32). age con destinatarios X25519
// cifra pero no dice quién cifró: con la clave pública de las copias cualquiera
// fabrica una copia que se descifra bien. Por eso el nodo firma cada copia con su
// propia clave Ed25519 (clave-firma-copias, solo de root, en la carpeta del nodo) y
// restaurar.sh comprueba la firma con la pública que guarda el cliente ANTES de
// descifrar o usar nada.
//
// La firma va aparte, junto a la copia: <copia>.firma. Es un texto con lo firmado
// (el «manifiesto»: el nombre, el tamaño y el SHA-256 de la copia cifrada, el nodo,
// la fecha y la versión) seguido de una firma SSHSIG de OpenSSH sobre ese texto.
// SSHSIG (PROTOCOL.sshsig de OpenSSH) porque se comprueba con `ssh-keygen -Y verify`,
// que está en casi cualquier máquina, aunque sea nueva y no tenga aún la imagen del
// actualizador; aquí se hace con la biblioteca estándar, sin dependencias.
//
// La fecha firmada no impide que alguien suba una copia vieja (y bien firmada) con
// un nombre nuevo, pero se ve: restaurar.sh enseña la fecha y el nombre firmados y
// avisa si el nombre no coincide.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Lo que fija el formato.
const (
	// EspacioFirma: el «namespace» de SSHSIG. Una firma hecha para otra cosa con la
	// misma clave no vale como firma de una copia.
	EspacioFirma = "sugardaddy-backup"
	// CabeceraFirma: la primera línea del fichero .firma.
	CabeceraFirma = "sugardaddy-backup-signature v1"
	// SufijoFirma: la firma de sugardaddy-<fecha>.tar.age es sugardaddy-<fecha>.tar.age.firma.
	SufijoFirma = ".firma"
	// ClaveFirma y ClaveFirmaPub: los ficheros de la carpeta del nodo.
	ClaveFirma    = "clave-firma-copias"
	ClaveFirmaPub = "clave-firma-copias.pub"
	// MarcaKit: la línea con la que la pública va en el kit de recuperación y en
	// clave-copias.age (age se salta las líneas que empiezan por «#»).
	MarcaKit = "# sugardaddy-signing-key: "

	inicioSSHSIG = "-----BEGIN SSH SIGNATURE-----"
	finSSHSIG    = "-----END SSH SIGNATURE-----"
	tipoEd25519  = "ssh-ed25519"
	// El tipo PEM de una privada de OpenSSH (por partes, para que no parezca una clave).
	tipoPEM = "OPENSSH " + "PRIVATE KEY"
)

// NombreFirma: el nombre de la firma de una copia.
var NombreFirma = regexp.MustCompile(`^sugardaddy-[0-9]{8}-[0-9]{6}\.tar\.age\.firma$`)

// NombreSubible: lo que el actualizador puede subir, bajar y borrar en el destino.
func NombreSubible(n string) bool { return NombreCopia.MatchString(n) || NombreFirma.MatchString(n) }

// Una pública de OpenSSH Ed25519: «ssh-ed25519 <base64 de 51 bytes>» y un comentario opcional.
var publicaSSH = regexp.MustCompile(`^ssh-ed25519 ([A-Za-z0-9+/]{68})(?: [^\r\n]*)?$`)

// DatosFirma es lo firmado.
type DatosFirma struct {
	Fichero  string // el nombre con que se hizo la copia
	Bytes    int64
	Sha256   string
	Nodo     string
	Fecha    string // RFC 3339, UTC
	Version  string
	Firmante string // la pública que firmó, «ssh-ed25519 AAAA…»
}

// ---------- Formato de cable de SSH ----------

func ponerCadena(b *bytes.Buffer, s []byte) {
	_ = binary.Write(b, binary.BigEndian, uint32(len(s)))
	b.Write(s)
}

func leerCadena(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("truncated")
	}
	return b[4 : 4+n], b[4+n:], nil
}

// cablePublica: la pública en el formato de cable (string "ssh-ed25519", string clave).
func cablePublica(pub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	ponerCadena(&b, []byte(tipoEd25519))
	ponerCadena(&b, pub)
	return b.Bytes()
}

func publicaDeCable(cable []byte) (ed25519.PublicKey, error) {
	tipo, resto, err := leerCadena(cable)
	if err != nil || string(tipo) != tipoEd25519 {
		return nil, errors.New("not an ssh-ed25519 key")
	}
	clave, resto, err := leerCadena(resto)
	if err != nil || len(resto) != 0 || len(clave) != ed25519.PublicKeySize {
		return nil, errors.New("malformed ssh-ed25519 key")
	}
	return ed25519.PublicKey(clave), nil
}

// LineaPublica: «ssh-ed25519 AAAA… comentario», como la escribe ssh-keygen.
func LineaPublica(pub ed25519.PublicKey, comentario string) string {
	l := tipoEd25519 + " " + base64.StdEncoding.EncodeToString(cablePublica(pub))
	if comentario = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' {
			return -1
		}
		return r
	}, comentario)); comentario != "" {
		l += " " + comentario
	}
	return l
}

// LeerPublica lee una línea «ssh-ed25519 AAAA… [comentario]».
func LeerPublica(linea string) (ed25519.PublicKey, error) {
	m := publicaSSH.FindStringSubmatch(strings.TrimSpace(linea))
	if m == nil {
		return nil, errors.New("not an ssh-ed25519 public key line")
	}
	cable, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		return nil, errors.New("not an ssh-ed25519 public key line")
	}
	return publicaDeCable(cable)
}

// HuellaPublica: la huella como la enseña ssh-keygen -l («SHA256:…»).
func HuellaPublica(pub ed25519.PublicKey) string {
	s := sha256.Sum256(cablePublica(pub))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// PublicaDeTexto busca la pública de firma en un texto: el kit de recuperación o
// clave-copias.age (la línea «# sugardaddy-signing-key: …») o un .pub (la línea
// «ssh-ed25519 …»). Devuelve «ssh-ed25519 AAAA…», sin el comentario, o "" si no hay.
func PublicaDeTexto(texto string) string {
	sc := bufio.NewScanner(strings.NewReader(texto))
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		l = strings.TrimSpace(strings.TrimPrefix(l, strings.TrimSpace(MarcaKit)))
		if _, err := LeerPublica(l); err == nil {
			return strings.Join(strings.Fields(l)[:2], " ")
		}
	}
	return ""
}

// ---------- La clave privada (formato openssh-key-v1, sin cifrar) ----------

// GenerarClaveFirma crea un par Ed25519 nuevo: la privada en el formato de
// OpenSSH (el que lee ssh-keygen) y la línea de la pública.
func GenerarClaveFirma(comentario string) ([]byte, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	var bloque bytes.Buffer
	var comprobar [4]byte
	if _, err := rand.Read(comprobar[:]); err != nil {
		return nil, "", err
	}
	bloque.Write(comprobar[:])
	bloque.Write(comprobar[:])
	ponerCadena(&bloque, []byte(tipoEd25519))
	ponerCadena(&bloque, pub)
	ponerCadena(&bloque, priv) // semilla y pública, 64 bytes
	ponerCadena(&bloque, []byte(comentario))
	for i := byte(1); bloque.Len()%8 != 0; i++ {
		bloque.WriteByte(i)
	}
	var b bytes.Buffer
	b.WriteString("openssh-key-v1\x00")
	ponerCadena(&b, []byte("none"))
	ponerCadena(&b, []byte("none"))
	ponerCadena(&b, nil)
	_ = binary.Write(&b, binary.BigEndian, uint32(1))
	ponerCadena(&b, cablePublica(pub))
	ponerCadena(&b, bloque.Bytes())
	return pemOpenSSH(b.Bytes()), LineaPublica(pub, comentario), nil
}

// pemOpenSSH: como lo escribe ssh-keygen, base64 en líneas de 70.
func pemOpenSSH(b []byte) []byte {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	out.WriteString("-----BEGIN " + tipoPEM + "-----\n")
	for len(s) > 70 {
		out.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	out.WriteString(s + "\n-----END " + tipoPEM + "-----\n")
	return []byte(out.String())
}

// LeerClaveFirma lee una privada Ed25519 de OpenSSH sin cifrar (la de
// GenerarClaveFirma o una de ssh-keygen -t ed25519 sin contraseña).
func LeerClaveFirma(texto []byte) (ed25519.PrivateKey, string, error) {
	bl, _ := pem.Decode(texto)
	if bl == nil || bl.Type != tipoPEM {
		return nil, "", errors.New("not an OpenSSH private key")
	}
	b := bl.Bytes
	if !bytes.HasPrefix(b, []byte("openssh-key-v1\x00")) {
		return nil, "", errors.New("not an OpenSSH private key")
	}
	b = b[len("openssh-key-v1\x00"):]
	var cifrado, kdf []byte
	var err error
	if cifrado, b, err = leerCadena(b); err != nil {
		return nil, "", err
	}
	if kdf, b, err = leerCadena(b); err != nil {
		return nil, "", err
	}
	if string(cifrado) != "none" || string(kdf) != "none" {
		return nil, "", errors.New("the signing key must not have a passphrase")
	}
	if _, b, err = leerCadena(b); err != nil { // opciones del kdf
		return nil, "", err
	}
	if len(b) < 4 || binary.BigEndian.Uint32(b) != 1 {
		return nil, "", errors.New("the key file must hold exactly one key")
	}
	b = b[4:]
	cablePub, b, err := leerCadena(b)
	if err != nil {
		return nil, "", err
	}
	pub, err := publicaDeCable(cablePub)
	if err != nil {
		return nil, "", err
	}
	bloque, _, err := leerCadena(b)
	if err != nil || len(bloque) < 8 || !bytes.Equal(bloque[:4], bloque[4:8]) {
		return nil, "", errors.New("malformed OpenSSH private key")
	}
	bloque = bloque[8:]
	tipo, bloque, err := leerCadena(bloque)
	if err != nil || string(tipo) != tipoEd25519 {
		return nil, "", errors.New("the signing key must be Ed25519")
	}
	pub2, bloque, err := leerCadena(bloque)
	if err != nil {
		return nil, "", err
	}
	priv, bloque, err := leerCadena(bloque)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return nil, "", errors.New("malformed OpenSSH private key")
	}
	comentario, _, err := leerCadena(bloque)
	if err != nil {
		return nil, "", err
	}
	clave := ed25519.PrivateKey(priv)
	if !bytes.Equal(pub2, pub) || !bytes.Equal(clave.Public().(ed25519.PublicKey), pub) {
		return nil, "", errors.New("the OpenSSH private key does not match its public key")
	}
	return clave, LineaPublica(pub, string(comentario)), nil
}

// ---------- SSHSIG ----------

func datosSSHSIG(mensaje []byte) []byte {
	h := sha512.Sum512(mensaje)
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	ponerCadena(&b, []byte(EspacioFirma))
	ponerCadena(&b, nil)
	ponerCadena(&b, []byte("sha512"))
	ponerCadena(&b, h[:])
	return b.Bytes()
}

// firmarSSHSIG devuelve la firma armada («-----BEGIN SSH SIGNATURE-----…»).
func firmarSSHSIG(clave ed25519.PrivateKey, mensaje []byte) []byte {
	firma := ed25519.Sign(clave, datosSSHSIG(mensaje))
	var sf bytes.Buffer
	ponerCadena(&sf, []byte(tipoEd25519))
	ponerCadena(&sf, firma)
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	_ = binary.Write(&b, binary.BigEndian, uint32(1))
	ponerCadena(&b, cablePublica(clave.Public().(ed25519.PublicKey)))
	ponerCadena(&b, []byte(EspacioFirma))
	ponerCadena(&b, nil)
	ponerCadena(&b, []byte("sha512"))
	ponerCadena(&b, sf.Bytes())
	s := base64.StdEncoding.EncodeToString(b.Bytes())
	var out strings.Builder
	out.WriteString(inicioSSHSIG + "\n")
	for len(s) > 70 {
		out.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	out.WriteString(s + "\n" + finSSHSIG + "\n")
	return []byte(out.String())
}

// comprobarSSHSIG comprueba la firma armada sobre el mensaje con una de las públicas.
// Devuelve la pública que firmó.
func comprobarSSHSIG(armada, mensaje []byte, publicas []ed25519.PublicKey) (ed25519.PublicKey, error) {
	t := strings.TrimSpace(string(armada))
	if !strings.HasPrefix(t, inicioSSHSIG) || !strings.HasSuffix(t, finSSHSIG) {
		return nil, errors.New("the signature is not an SSH signature")
	}
	t = strings.Join(strings.Fields(t[len(inicioSSHSIG):len(t)-len(finSSHSIG)]), "")
	b, err := base64.StdEncoding.DecodeString(t)
	if err != nil || !bytes.HasPrefix(b, []byte("SSHSIG")) || len(b) < 10 {
		return nil, errors.New("the signature is malformed")
	}
	b = b[6:]
	if binary.BigEndian.Uint32(b) != 1 {
		return nil, errors.New("unknown SSH signature version")
	}
	b = b[4:]
	campos := make([][]byte, 5)
	for i := range campos {
		if campos[i], b, err = leerCadena(b); err != nil {
			return nil, errors.New("the signature is malformed")
		}
	}
	if len(b) != 0 {
		return nil, errors.New("the signature is malformed")
	}
	pub, err := publicaDeCable(campos[0])
	if err != nil {
		return nil, err
	}
	if string(campos[1]) != EspacioFirma {
		return nil, fmt.Errorf("the signature is for %q, not for a Sugardaddy backup", campos[1])
	}
	if string(campos[3]) != "sha512" {
		return nil, errors.New("unsupported signature hash")
	}
	tipo, resto, err := leerCadena(campos[4])
	if err != nil || string(tipo) != tipoEd25519 {
		return nil, errors.New("the signature is not Ed25519")
	}
	firma, resto, err := leerCadena(resto)
	if err != nil || len(resto) != 0 || len(firma) != ed25519.SignatureSize {
		return nil, errors.New("the signature is malformed")
	}
	conocida := false
	for _, p := range publicas {
		if p.Equal(pub) {
			conocida = true
		}
	}
	if !conocida {
		return pub, fmt.Errorf("it was signed by another key (%s), not by the one you gave", HuellaPublica(pub))
	}
	// Lo firmado no lleva el campo «reservado» de la firma: se rehace con el vacío,
	// y una firma con otro reservado no casa.
	if len(campos[2]) != 0 || !ed25519.Verify(pub, datosSSHSIG(mensaje), firma) {
		return pub, errors.New("the signature does not match: the backup or its signature was changed")
	}
	return pub, nil
}

// ---------- El fichero .firma ----------

var (
	campoManifiesto = regexp.MustCompile(`^(file|bytes|sha256|node|date|version|signer) (.*)$`)
	textoSeguro     = regexp.MustCompile(`^[A-Za-z0-9._:+-]{0,100}$`)
)

func (d DatosFirma) manifiesto() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nfile %s\nbytes %d\nsha256 %s\nnode %s\ndate %s\nversion %s\nsigner %s\n",
		CabeceraFirma, d.Fichero, d.Bytes, d.Sha256, d.Nodo, d.Fecha, d.Version, d.Firmante)
	return []byte(b.String())
}

// FirmarCopia firma la copia de la ruta y devuelve el contenido de su .firma.
func FirmarCopia(clavePEM []byte, ruta, nodo, version string, ahora time.Time) ([]byte, error) {
	clave, pub, err := LeerClaveFirma(clavePEM)
	if err != nil {
		return nil, err
	}
	suma, n, err := HuellaFichero(ruta)
	if err != nil {
		return nil, err
	}
	limpio := func(s string) string {
		if textoSeguro.MatchString(s) {
			return s
		}
		return "unknown"
	}
	d := DatosFirma{
		Fichero:  filepath.Base(ruta),
		Bytes:    n,
		Sha256:   suma,
		Nodo:     limpio(nodo),
		Fecha:    ahora.UTC().Format(time.RFC3339),
		Version:  limpio(version),
		Firmante: strings.Join(strings.Fields(pub)[:2], " "),
	}
	if !NombreCopia.MatchString(d.Fichero) && !NombreCopiaVieja.MatchString(d.Fichero) {
		return nil, fmt.Errorf("%s is not a backup name", d.Fichero)
	}
	m := d.manifiesto()
	return append(m, firmarSSHSIG(clave, m)...), nil
}

// separarFirma parte un .firma en el manifiesto (lo firmado) y la firma armada.
func separarFirma(firma []byte) ([]byte, []byte, error) {
	i := bytes.Index(firma, []byte(inicioSSHSIG))
	if i <= 0 || !bytes.HasPrefix(firma, []byte(CabeceraFirma+"\n")) {
		return nil, nil, errors.New("it is not a Sugardaddy backup signature")
	}
	return firma[:i], firma[i:], nil
}

func leerManifiesto(m []byte) (DatosFirma, error) {
	var d DatosFirma
	vistos := map[string]bool{}
	lineas := strings.Split(strings.TrimSuffix(string(m), "\n"), "\n")
	for _, l := range lineas[1:] {
		c := campoManifiesto.FindStringSubmatch(l)
		if c == nil || vistos[c[1]] {
			return d, errors.New("the signature has an unknown or repeated field")
		}
		vistos[c[1]] = true
		switch c[1] {
		case "file":
			d.Fichero = c[2]
		case "bytes":
			n, err := strconv.ParseInt(c[2], 10, 64)
			if err != nil || n < 0 {
				return d, errors.New("the signature has a malformed size")
			}
			d.Bytes = n
		case "sha256":
			d.Sha256 = c[2]
		case "node":
			d.Nodo = c[2]
		case "date":
			d.Fecha = c[2]
		case "version":
			d.Version = c[2]
		case "signer":
			d.Firmante = c[2]
		}
	}
	if len(vistos) != 7 {
		return d, errors.New("the signature is missing fields")
	}
	if b, err := hex.DecodeString(d.Sha256); err != nil || len(b) != sha256.Size {
		return d, errors.New("the signature has a malformed SHA-256")
	}
	return d, nil
}

// ComprobarFirma comprueba el .firma de la copia de la ruta con alguna de las
// públicas (líneas «ssh-ed25519 …»): que lo firmó una de ellas y que la copia es
// la firmada (tamaño y SHA-256). No abre la copia más que para leer sus bytes.
func ComprobarFirma(firma []byte, ruta string, publicas []string) (DatosFirma, error) {
	var claves []ed25519.PublicKey
	for _, p := range publicas {
		if k, err := LeerPublica(p); err == nil {
			claves = append(claves, k)
		}
	}
	if len(claves) == 0 {
		return DatosFirma{}, errors.New("there is no public signing key to check the signature with")
	}
	m, armada, err := separarFirma(firma)
	if err != nil {
		return DatosFirma{}, err
	}
	if _, err := comprobarSSHSIG(armada, m, claves); err != nil {
		return DatosFirma{}, err
	}
	d, err := leerManifiesto(m)
	if err != nil {
		return d, err
	}
	f, err := os.Open(ruta)
	if err != nil {
		return d, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return d, err
	}
	if n != d.Bytes || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), d.Sha256) {
		return d, errors.New("the backup is not the one that was signed (its size or SHA-256 differs): it was changed")
	}
	return d, nil
}

// ComprobarManifiesto comprueba solo la firma del manifiesto de un .firma (lo que
// hace restaurar.sh con la imagen; el tamaño y el SHA-256 de la copia los mira él).
func ComprobarManifiesto(firma []byte, publica string) error {
	k, err := LeerPublica(publica)
	if err != nil {
		return err
	}
	m, armada, err := separarFirma(firma)
	if err != nil {
		return err
	}
	if _, err := comprobarSSHSIG(armada, m, []ed25519.PublicKey{k}); err != nil {
		return err
	}
	_, err = leerManifiesto(m)
	return err
}
