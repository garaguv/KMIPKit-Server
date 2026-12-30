import type { Names } from "./names";
import type { en } from "./names.en";

/** What is in English has to be here too. What the server says of a setting and of KMIP is in `help.es.ts`. */
export const es: Names & typeof en = {
  backend: {
    degraded: "Degradado",
    down: "Caído",
    ok: "Funciona",
    settling: "Ha vuelto, y se termina lo que quedó a medias",
  },
  capability: {
    "call.CreateKey": "Crea una clave",
    "call.CreateKeyPair": "Crea una clave privada, con su clave pública",
    "call.Crypt": "Cifra y descifra",
    "call.Decapsulate": "Obtiene un secreto compartido, con una clave privada",
    "call.DeriveKey": "Crea una clave a partir de otra",
    "call.Encapsulate": "Crea un secreto para compartirlo con quien tiene una clave privada",
    "call.ExportKey": "Entrega el material de una clave",
    "call.FindKey": "Busca las claves que tienen una etiqueta",
    "call.ImportKey": "Guarda una clave creada en otro sitio",
    "call.JoinKey": "Crea una clave a partir de sus partes",
    "call.ListKeys": "Enumera las claves que tiene",
    "call.Mac": "Calcula un MAC",
    "call.Random": "Da bytes aleatorios",
    "call.RefreshRef": "Da la referencia más reciente de una clave",
    "call.Sign": "Firma",
    "call.Verify": "Verifica una firma",
    "call.VerifyMac": "Verifica un MAC",
    "class.Opaque": "Objetos opacos",
    "class.Private": "Claves privadas",
    "class.SecretData": "Datos secretos",
    "class.Symmetric": "Claves simétricas",
    "destroy.Immediate": "Una clave que se destruye desaparece en el momento.",
    "destroy.Scheduled": "Una clave que se destruye la borra el backend más tarde.",
    "labels.false": "No escribe el identificador de una clave como su etiqueta.",
    "labels.true": "Escribe el identificador de una clave como su etiqueta.",
    "listing.Full": "Puede enumerar sus claves, de la primera a la última.",
    "listing.No":
      "No puede enumerar sus claves: no hay nada que incorporar, y una clave que no es de ningún objeto no se encuentra.",
    "listing.Since": "Puede enumerar sus claves y, después, solo las nuevas.",
    "storage.InReference":
      "Las claves están selladas dentro del catálogo, y el backend no guarda nada.",
    "storage.Resident": "Las claves están en el backend.",
  },
  error: {
    adoption_refused: "Las claves no se pueden incorporar así.",
    bad_cursor: "Esta página de la lista ya no existe: hay que volver a la primera.",
    bad_request: "El servidor no entiende lo que se le ha pedido.",
    busy: "El servidor ya está haciendo esto, o algo incompatible con ello. Se puede volver a intentar más tarde.",
    catalogue_unavailable: "El catálogo del servidor no responde.",
    changes_off: "La configuración del servidor no permite cambiar nada desde la consola.",
    configuration_changed:
      "El fichero de configuración no es el que se había leído: hay que volver a leerlo.",
    configuration_invalid: "La configuración no es válida.",
    file_not_editable: "Este cambio hay que hacerlo a mano en el fichero de configuración.",
    file_not_writable: "El servidor no puede escribir en su fichero de configuración.",
    internal: "El servidor ha fallado. El motivo está en su registro.",
    kmip_off:
      "La configuración del servidor no permite pedir operaciones de KMIP desde la consola.",
    kmip_refused: "KMIP lo ha rechazado.",
    method_not_allowed: "El servidor no hace esto aquí.",
    not_allowed: "Este cliente puede mirar, pero no hacer esto.",
    not_compared: "No ha terminado ninguna comparación desde que se restauró el catálogo.",
    not_found: "El servidor no lo tiene.",
    not_from_the_console: "El servidor no ha reconocido la petición como de la consola.",
    not_json: "El servidor no entiende lo que se le ha enviado.",
    not_restored: "El catálogo no viene de una copia, o ya se había aceptado.",
    no_such_call: "Este servidor todavía no hace esto.",
    no_such_operation: "Este servidor no hace esa operación de KMIP aquí.",
    not_signed_in: "No hay ninguna sesión iniciada.",
    timeout: "El servidor no ha respondido a tiempo.",
    too_large: "Es demasiado grande para el servidor.",
    too_many_attempts: "Demasiados intentos.",
    unexpected_answer: "Lo que ha respondido no es el servidor, o hay algo entre medias.",
    unreachable: "El servidor no responde.",
    wrong_user_or_password: "El usuario o la contraseña no son correctos.",
    ApplicationNamespaceNotSupported:
      "Application Namespace Not Supported: el servidor no sabe escribir los datos de ese Application Namespace.",
    AttestationFailed:
      "Attestation Failed: lo que ha dado el cliente para demostrar lo que es no vale.",
    AttestationRequired: "Attestation Required: el cliente tiene que demostrar antes lo que es.",
    AttributeInstanceNotFound:
      "Attribute Instance Not Found: el atributo del objeto no tiene ese valor.",
    AttributeNotFound: "Attribute Not Found: el objeto no tiene ese atributo.",
    AttributeReadOnly: "Attribute Read Only: un cliente no cambia este atributo.",
    AttributeSingleValued:
      "Attribute Single Valued: el atributo tiene un solo valor, y el objeto ya lo tiene.",
    AuthenticationNotSuccessful: "Authentication Not Successful: KMIP no acepta a quien lo pide.",
    BadCryptographicParameters:
      "Bad Cryptographic Parameters: los parámetros criptográficos no son correctos.",
    BadPassword:
      "Bad Password: la contraseña que protege la clave en PKCS#12 falta, o no se puede usar.",
    CircularLinkError: "Circular Link Error: con ese enlace un objeto sería su propio padre.",
    CodecError: "Codec Error: el mensaje está mal escrito, y no se puede leer.",
    ConstraintViolation:
      "Constraint Violation: no lo permite una regla del servidor para los atributos de un objeto.",
    CryptographicFailure: "Cryptographic Failure: la operación criptográfica ha fallado.",
    DuplicateProcessRequest: "Duplicate Process Request: se ha vuelto a pedir, y ya estaba hecho.",
    EncodingOptionError:
      "Encoding Option Error: el servidor no envuelve una clave con esa Encoding Option.",
    FeatureNotSupported:
      "Feature Not Supported: el servidor hace la operación, pero no de esta manera.",
    GeneralFailure: "General Failure: el servidor no ha podido hacerlo.",
    IllegalObjectType: "Illegal Object Type: esto no se pide de un objeto de este tipo.",
    IncompatibleCryptographicUsageMask:
      "Incompatible Cryptographic Usage Mask: la Cryptographic Usage Mask de la clave no tiene este uso.",
    InternalServerError:
      "Internal Server Error: el servidor ha fallado, y el motivo está en su registro.",
    InvalidAsynchronousCorrelationValue:
      "Invalid Asynchronous Correlation Value: no hay nada en curso con ese Asynchronous Correlation Value.",
    InvalidAttribute: "Invalid Attribute: este atributo no va en esta operación, o en este objeto.",
    InvalidAttributeValue: "Invalid Attribute Value: el atributo no puede tener ese valor.",
    InvalidCorrelationValue:
      "Invalid Correlation Value: el servidor no tiene nada a medias con ese Correlation Value.",
    InvalidCSR: "Invalid CSR: la solicitud de certificado no es válida.",
    InvalidDataType: "Invalid Data Type: el valor no es del tipo que va ahí.",
    InvalidField: "Invalid Field: algo de la petición no puede tener ese valor.",
    InvalidMessage: "Invalid Message: KMIP no entiende la petición.",
    InvalidObjectType: "Invalid Object Type: esta operación no es para un objeto de este tipo.",
    InvalidTicket: "Invalid Ticket: el tique no vale, o ya no vale.",
    ItemNotFound: "Item Not Found: el servidor no lo tiene.",
    KeyCompressionTypeNotSupported:
      "Key Compression Type Not Supported: el servidor no da esta clave comprimida de esa manera.",
    KeyFormatTypeNotSupported:
      "Key Format Type Not Supported: el servidor no da este objeto en ese formato.",
    KeyValueNotPresent: "Key Value Not Present: el servidor tiene el objeto, pero no su clave.",
    KeyWrapTypeNotSupported:
      "Key Wrap Type Not Supported: el servidor no da una clave envuelta de esa manera.",
    MissingData: "Missing Data: a la petición le falta algo que la operación necesita.",
    MissingInitializationVector:
      "Missing Initialization Vector: la operación necesita un vector de inicialización, y no lo hay.",
    MultiValuedAttribute:
      "Multi Valued Attribute: el atributo tiene varios valores, y no se dice cuál.",
    NonUniqueNameAttribute: "Non Unique Name Attribute: otro objeto del servidor tiene ese nombre.",
    NotAuthorised: "Not Authorised: quien lo pide no puede hacer esto.",
    NotExtractable: "Not Extractable: la clave no sale del servidor.",
    NumericRange: "Numeric Range: el número no cabe en su tipo.",
    ObjectAlreadyExists: "Object Already Exists: otro objeto tiene ese identificador.",
    ObjectArchived: "Object Archived: el objeto está archivado, y antes hay que recuperarlo.",
    ObjectDestroyed: "Object Destroyed: el objeto está destruido, y su clave no vuelve.",
    ObjectNotFound: "Object Not Found: no existe ese objeto, o es de otro cliente.",
    OperationCanceledByRequester:
      "Operation Canceled By Requester: la ha cancelado quien la pidió.",
    OperationNotSupported: "Operation Not Supported: este servidor no hace aquí esta operación.",
    PermissionDenied:
      "Permission Denied: esto no lo puede hacer quien lo pide, o no se puede hacer aquí.",
    PKCS_11CodecError:
      "PKCS#11 Codec Error: lo que se da a la función de PKCS#11 está mal escrito.",
    PKCS_11InvalidFunction: "PKCS#11 Invalid Function: PKCS#11 no tiene esa función.",
    PKCS_11InvalidInterface:
      "PKCS#11 Invalid Interface: el servidor no tiene esa interfaz de PKCS#11.",
    PrivateProtectionStorageUnavailable:
      "Private Protection Storage Unavailable: el servidor no puede guardar la clave privada donde se le pide.",
    ProtectionStorageUnavailable:
      "Protection Storage Unavailable: el servidor no puede guardar la clave donde se le pide.",
    PublicProtectionStorageUnavailable:
      "Public Protection Storage Unavailable: el servidor no puede guardar la clave pública donde se le pide.",
    ReadOnlyAttribute: "Read Only Attribute: un cliente no pone este atributo.",
    ResponseTooLarge:
      "Response Too Large: la respuesta es mayor de lo que se puede dar, y no se ha hecho nada.",
    Sensitive: "Sensitive: la clave no sale del servidor en claro.",
    ServerLimitExceeded: "Server Limit Exceeded: es más de lo que permite el servidor.",
    UnknownEnumeration:
      "Unknown Enumeration: el servidor no conoce uno de los nombres de la petición.",
    UnknownMessageExtension:
      "Unknown Message Extension: el servidor no conoce la extensión que viene con la petición.",
    UnknownObjectGroup: "Unknown Object Group: el servidor no tiene ese Object Group.",
    UnknownTag: "Unknown Tag: el servidor no conoce una de las etiquetas de la petición.",
    UnsupportedAttribute:
      "Unsupported Attribute: la norma tiene este atributo, y este servidor no.",
    UnsupportedCryptographicParameters:
      "Unsupported Cryptographic Parameters: la norma tiene estos parámetros criptográficos, y este servidor no.",
    UnsupportedProtocolVersion:
      "Unsupported Protocol Version: el servidor no hace esto en esa versión de KMIP.",
    UsageLimitExceeded: "Usage Limit Exceeded: a la clave no le quedan tantos usos.",
    WrappingObjectArchived: "Wrapping Object Archived: la clave que envuelve está archivada.",
    WrappingObjectDestroyed: "Wrapping Object Destroyed: la clave que envuelve está destruida.",
    WrappingObjectNotFound:
      "Wrapping Object Not Found: no existe esa clave para envolver, o es de otro cliente.",
    WrongKeyLifecycleState: "Wrong Key Lifecycle State: el estado del objeto no lo permite.",
  },
  journal: {
    Attributes: "Cambio de atributos",
    Create: "Creación de una clave",
    Destroy: "Destrucción de una clave",
    Import: "Entrada de una clave de fuera",
    Replace: "Destrucción de una clave que otra ha sustituido",
    State: "Cambio de estado",
  },
  metric: {
    kmipkit_audit_failing: "Falló el último intento de encadenar y enviar la auditoría",
    kmipkit_audit_oldest_seconds: "Cuánto lleva esperando la línea de auditoría más antigua",
    kmipkit_audit_waiting_lines: "Líneas de auditoría que esperan",
    kmipkit_backend_state: "Estado del backend",
    kmipkit_build_info: "Las versiones del servidor y de su plugin",
    kmipkit_can_serve: "El servidor puede dar servicio",
    kmipkit_catalogue_up: "El catálogo responde",
    kmipkit_comparison_age_seconds: "Tiempo desde la última comparación",
    kmipkit_comparison_differences: "Diferencias en la última comparación",
    "kmipkit_comparison_differences{kind=back}": "La clave faltaba y ha vuelto",
    "kmipkit_comparison_differences{kind=different}": "La clave no es lo que dice el catálogo",
    "kmipkit_comparison_differences{kind=gone}": "El backend no tiene la clave",
    "kmipkit_comparison_differences{kind=unknown}": "La clave no es de ningún objeto",
    kmipkit_comparison_failing: "La última comparación no llegó hasta el final",
    kmipkit_comparison_objects: "Objetos con clave, en la última comparación",
    kmipkit_configuration_failing: "El fichero de configuración no se ha podido volver a leer",
    kmipkit_connections_accepted_total: "Conexiones admitidas",
    kmipkit_connections_limit: "Máximo de conexiones a la vez",
    kmipkit_connections_open: "Conexiones abiertas",
    kmipkit_connections_refused_total: "Conexiones rechazadas",
    "kmipkit_connections_refused_total{reason=balancer_header}":
      "Venía de un balanceador, sin su cabecera",
    "kmipkit_connections_refused_total{reason=client_limit}":
      "Su cliente ya tenía abiertas todas las que puede",
    "kmipkit_connections_refused_total{reason=denied}": "Su certificado está denegado",
    "kmipkit_connections_refused_total{reason=handshake_limit}":
      "Demasiadas negociaciones TLS de su máquina a la vez",
    "kmipkit_connections_refused_total{reason=limit}":
      "Ya había abiertas todas las que puede haber",
    "kmipkit_connections_refused_total{reason=not_enrolled}":
      "Su certificado no es de ningún cliente",
    "kmipkit_connections_refused_total{reason=silent}": "Terminó antes de decir nada",
    "kmipkit_connections_refused_total{reason=system}":
      "El sistema no tenía fichero o hilo para ella",
    "kmipkit_connections_refused_total{reason=tls}": "Falló la negociación TLS",
    kmipkit_console_connections_limit: "Máximo de conexiones con la consola a la vez",
    kmipkit_console_connections_open: "Conexiones abiertas con la consola",
    kmipkit_console_connections_refused_total: "Conexiones con la consola rechazadas",
    "kmipkit_console_connections_refused_total{reason=balancer_header}":
      "Venía de un balanceador, sin su cabecera",
    "kmipkit_console_connections_refused_total{reason=client_limit}":
      "Su cliente ya tenía abiertas todas las que puede",
    "kmipkit_console_connections_refused_total{reason=denied}": "Su certificado está denegado",
    "kmipkit_console_connections_refused_total{reason=handshake_limit}":
      "Demasiadas negociaciones TLS de su máquina a la vez",
    "kmipkit_console_connections_refused_total{reason=limit}":
      "Ya había abiertas todas las que puede haber",
    "kmipkit_console_connections_refused_total{reason=no_console}":
      "Su cliente no tiene la consola",
    "kmipkit_console_connections_refused_total{reason=not_enrolled}":
      "Su certificado no es de ningún cliente",
    "kmipkit_console_connections_refused_total{reason=silent}": "Terminó antes de decir nada",
    "kmipkit_console_connections_refused_total{reason=system}":
      "El sistema no tenía fichero o hilo para ella",
    "kmipkit_console_connections_refused_total{reason=tls}": "Falló la negociación TLS",
    kmipkit_console_request_duration_seconds: "Cuánto tardan las peticiones de la consola",
    kmipkit_console_requests_total: "Peticiones de la consola respondidas",
    "kmipkit_console_requests_total{call=other}": "Algo que no es ninguna llamada",
    "kmipkit_console_requests_total{call=page}": "Los ficheros de la página",
    kmipkit_console_sessions: "Usuarios con la sesión iniciada en la consola",
    kmipkit_journal_oldest_seconds: "Cuánto lleva abierta en el diario la operación más antigua",
    kmipkit_journal_open: "Operaciones abiertas en el diario",
    kmipkit_plugin_call_duration_seconds: "Cuánto tardan las llamadas al plugin",
    kmipkit_plugin_calls_limit: "Máximo de llamadas al plugin a la vez",
    kmipkit_plugin_calls_not_made_total: "Llamadas que no llegaron al plugin",
    "kmipkit_plugin_calls_not_made_total{reason=down}": "El backend estaba caído",
    "kmipkit_plugin_calls_not_made_total{reason=no_turn}": "No le llegó el turno a tiempo",
    kmipkit_plugin_calls_running: "Llamadas en el plugin",
    kmipkit_plugin_calls_total: "Llamadas al plugin",
    kmipkit_plugin_calls_waiting: "Llamadas que esperan turno",
    kmipkit_request_duration_seconds: "Cuánto tardan las peticiones",
    kmipkit_requests_total: "Peticiones respondidas",
  },
  node: {
    degraded: "Disponible, con avisos",
    not_serving: "No disponible",
    serving: "Disponible",
  },
  outcome: {
    failed: "Ha fallado",
    intention: "A punto de intentarse",
    success: "Hecho",
    unknown: "No se sabe",
  },
  reason: {
    audit: "La auditoría no se puede encadenar o enviar",
    backend: "Algo va mal en el backend",
    catalogue: "PostgreSQL no responde",
    comparison: "La última comparación no llegó hasta el final",
    configuration: "El fichero de configuración no se ha podido volver a leer",
    keys: "Al backend le faltan claves, o las tiene distintas",
    restored: "El catálogo se restauró de una copia, y nadie lo ha aceptado",
  },
  run: {
    done: "Terminado",
    failed: "Ha fallado",
    never: "Nunca se ha pedido",
    running: "En curso",
    stopped: "Detenido",
  },
  secret_data: {
    Password: "Contraseña",
    Seed: "Semilla",
  },
  /** Those of table 604 of KMIP 3.0, as the standard writes them, in every language. */
  state: {
    Active: "Active",
    Compromised: "Compromised",
    Deactivated: "Deactivated",
    Destroyed: "Destroyed",
    DestroyedCompromised: "Destroyed Compromised",
    PreActive: "Pre-Active",
  },
  state_means: {
    Active: "Está en uso: cifra y firma, y descifra y verifica.",
    Compromised:
      "Puede que otro la tenga. Ya no protege nada nuevo, y lo que protegió se abre con cuidado, si la configuración deja al cliente. Se puede destruir.",
    Deactivated:
      "Ya no protege nada nuevo. Lo que protegió se puede abrir todavía, si la configuración deja al cliente (process_with_keys). Se puede destruir.",
    Destroyed: "Su clave se borró y no vuelve. Lo que se sabe del objeto se queda.",
    DestroyedCompromised:
      "Su clave se borró, y puede que otro la tuviera: lo que protegió puede conocerse.",
    PreActive:
      "Está hecho y todavía no se usa: ni protege ni abre nada. Se puede activar o destruir.",
  },
  task: {
    adoption: "La incorporación de claves del backend",
    audit_verification: "La comprobación de la cadena de auditoría",
    comparison: "La comparación del catálogo con el backend",
  },
  type: {
    Certificate: "Certificado",
    CertificateRequest: "Petición de certificado",
    OpaqueObject: "Objeto opaco",
    PGPKey: "Clave PGP",
    PrivateKey: "Clave privada",
    PublicKey: "Clave pública",
    SecretData: "Dato secreto",
    SplitKey: "Parte de una clave",
    SymmetricKey: "Clave simétrica",
  },
  verification: {
    broken: "Rota",
    fits: "Es correcta",
    never: "Nunca se ha comprobado",
    running: "Comprobándose",
    unread: "No se ha leído hasta el final",
  },
};
