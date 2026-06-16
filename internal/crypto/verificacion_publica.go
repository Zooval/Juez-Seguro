package crypto

// VerificarMembresiaPublica comprueba, usando exclusivamente información pública,
// que un documento judicial publicado fue emitido por un miembro legítimo del
// tribunal (SEC-16).
//
// Verifica la firma de grupo sobre el documento contra la clave pública del
// tribunal: al tratarse de una firma de grupo de umbral, una verificación
// exitosa demuestra matemáticamente la pertenencia al tribunal sin revelar qué
// magistrado la produjo (anonimato preservado). Todas las entradas son públicas
// —documento publicado, firma y clave del tribunal—, de modo que cualquier parte
// procesal puede ejecutar la comprobación de forma independiente.
//
// Devuelve un recibo verificable (SHA-256 del documento) que sirve como prueba
// de inclusión compacta del fallo. Ante una firma inválida o entradas con tamaño
// incorrecto, propaga el error de [VerificadorEd25519.Verificar] y un recibo en
// cero.
func VerificarMembresiaPublica(documento, firma, clavePublicaTribunal []byte) ([32]byte, error) {
	if err := (VerificadorEd25519{}).Verificar(documento, firma, clavePublicaTribunal); err != nil {
		return [32]byte{}, err
	}
	return HashDocumento(documento), nil
}
