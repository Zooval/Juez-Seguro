package contracts

// Topología de mensajería del flujo de un fallo (NATS JetStream).
//
//	cliente --HTTP--> gateway --[fallos.entrada]--> validador
//	                                                    |
//	                       (firma + integridad OK) --[fallos.validados]--> persistencia
const (
	// StreamFallos es el stream JetStream que cubre los asuntos del flujo.
	StreamFallos = "FALLOS"
	// AsuntoEntrada: sobres firmados que el gateway encola para validar.
	AsuntoEntrada = "fallos.entrada"
	// AsuntoValidados: fallos ya verificados, listos para persistir en el ledger.
	AsuntoValidados = "fallos.validados"
	// AsuntoComodin abarca todos los asuntos del flujo para el stream.
	AsuntoComodin = "fallos.>"

	// Nombres durables de los consumidores (permiten retomar tras un reinicio).
	// Cada consumidor durable sobre el mismo asunto recibe su propia copia: así
	// persistencia y auditoría procesan `fallos.validados` de forma independiente
	// (la auditoría no depende de que la persistencia haya terminado, ni viceversa).
	DurableValidador    = "validador"
	DurablePersistencia = "persistencia"
	DurableAuditoria    = "auditoria"
)
