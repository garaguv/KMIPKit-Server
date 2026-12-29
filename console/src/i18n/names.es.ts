import type { Names } from "./names";
import type { en } from "./names.en";

/** What is in English has to be here too. A setting or a metric that is not here is said by the server. */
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
    "call.Encapsulate": "Crea un secreto para compartirlo con quien tiene una clave privada",
    "call.ExportKey": "Entrega el material de una clave",
    "call.FindKey": "Busca las claves que tienen una etiqueta",
    "call.ImportKey": "Guarda una clave creada en otro sitio",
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
    method_not_allowed: "El servidor no hace esto aquí.",
    not_allowed: "Este cliente puede mirar, pero no hacer esto.",
    not_compared: "No ha terminado ninguna comparación desde que se restauró el catálogo.",
    not_found: "El servidor no lo tiene.",
    not_from_the_console: "El servidor no ha reconocido la petición como de la consola.",
    not_json: "El servidor no entiende lo que se le ha enviado.",
    not_restored: "El catálogo no viene de una copia, o ya se había aceptado.",
    not_yet: "Este servidor todavía no hace esto.",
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
    degraded: "Da servicio, pero algo va mal",
    not_serving: "No da servicio",
    serving: "Da servicio",
  },
  outcome: {
    failed: "Ha fallado",
    intention: "A punto de intentarse",
    success: "Hecho",
    unknown: "No se sabe",
  },
  reason: {
    audit: "El registro de auditoría no se puede encadenar o enviar",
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
  setting: {
    // In the order of the description. The longer texts are said by the server.
    listen: {
      summary: "Dónde escucha el servidor, y como quién.",
      title: "Dónde, y como quién",
    },
    "listen.address": {
      summary: "La dirección y el puerto de KMIP sobre TLS.",
    },
    "listen.certificate_file": {
      summary: "El certificado del servidor, en PEM, seguido de su cadena.",
    },
    "listen.key_file": {
      summary: "La clave privada del servidor, en PEM y sin cifrar.",
    },
    "listen.client_ca_file": {
      summary: "Las autoridades que pueden haber firmado el certificado de un cliente, en PEM.",
    },
    "listen.minimum_tls_version": {
      summary: "El TLS más antiguo que se habla.",
      values: {
        "1.2": "TLS 1.2 y TLS 1.3.",
        "1.3": "Solo TLS 1.3. Un cliente que no hable más que 1.2 no puede entrar.",
      },
    },
    "listen.tls13_cipher_suites": {
      summary: "Los conjuntos de cifrado de TLS 1.3, el preferido primero.",
    },
    "listen.tls13_cipher_suites[]": {
      summary: "Un conjunto de cifrado de TLS 1.3.",
      values: {
        TLS_AES_256_GCM_SHA384: "AES-256 en GCM.",
        TLS_CHACHA20_POLY1305_SHA256: "ChaCha20 con Poly1305.",
        TLS_AES_128_GCM_SHA256: "AES-128 en GCM. Los perfiles de OASIS piden un servidor sin él.",
      },
    },
    "listen.proxy_protocol_from": {
      summary:
        "Los balanceadores que dicen quién se conectó a ellos, con el protocolo PROXY, para las dos puertas.",
      without:
        "La dirección de un cliente es la que se conecta: detrás de un balanceador, la del balanceador.",
    },
    "listen.proxy_protocol_from[]": {
      summary:
        "La dirección de un balanceador, `10.0.0.5`, o la red en la que están, `10.0.1.0/24`.",
    },
    "listen.https": {
      summary: "Una segunda puerta: los mensajes de KMIP en peticiones HTTP, en TTLV, JSON o XML.",
      without: "No hay puerta por HTTPS.",
    },
    "listen.https.address": {
      summary: "La dirección y el puerto, distintos de los de `listen.address`.",
    },
    "listen.https.path": {
      summary: "La ruta de las peticiones.",
    },
    "listen.https.accept_other_forms": {
      summary: "Si se leen también dos formas de JSON y de XML que KMIP no define.",
    },
    limits: {
      summary: "Cuánto puede ocupar un cliente. Si hay varios nodos, son de cada uno.",
      title: "Cuánto puede ocupar un cliente",
    },
    "limits.max_connections": {
      summary: "Las conexiones abiertas a la vez, también las que están en su negociación de TLS.",
    },
    "limits.max_connections_per_client": {
      summary: "Las conexiones abiertas a la vez de un cliente.",
    },
    "limits.max_request_bytes": {
      summary: "La petición más grande.",
    },
    "limits.max_batch_items": {
      summary: "El máximo de elementos en una petición.",
    },
    "limits.max_response_bytes": {
      summary: "La respuesta más grande.",
    },
    "limits.max_depth": {
      summary: "Hasta dónde puede haber estructuras dentro de estructuras en una petición.",
    },
    "limits.handshake_timeout_seconds": {
      summary: "Cuánto puede tardar toda la negociación de TLS.",
    },
    "limits.idle_timeout_seconds": {
      summary: "Cuánto puede estar callada una conexión.",
    },
    "limits.shutdown_timeout_seconds": {
      summary:
        "Cuánto tienen para terminar las peticiones que se están contestando cuando se manda parar el servidor.",
    },
    "limits.password_failures": {
      summary:
        "Las contraseñas incorrectas seguidas, de un usuario desde una dirección, que no hacen esperar.",
    },
    "limits.password_longest_wait_seconds": {
      summary: "La más larga de esas esperas.",
    },
    "limits.ticket_longest_seconds": {
      summary: "Lo máximo que dura un ticket de Login, y lo que dura el que no pide nada.",
    },
    "limits.tickets_per_user": {
      summary: "Los tickets de un usuario de un cliente que valen a la vez.",
    },
    clients: {
      summary: "Quién entra, y qué puede hacer cada uno.",
      title: "Quién entra, y qué puede hacer cada uno",
      without: "Nadie entra.",
    },
    "clients[]": {
      summary: "Un cliente: un certificado que se ha dado de alta, y lo que puede hacer.",
    },
    "clients[].name": {
      summary: "Su nombre, el que se quiera.",
    },
    "clients[].tenant": {
      summary: "La organización a la que pertenece: no ve nada de otro.",
    },
    "clients[](certificate)": {
      summary: "Cuál es su certificado.",
      title: "Certificado",
    },
    "clients[].certificate_sha256": {
      summary: "Ese certificado y ningún otro, por su SHA-256.",
    },
    "clients[].issuer_and_serial_number": {
      summary: "El certificado con ese número que firmó una autoridad.",
    },
    "clients[].issuer_and_serial_number.issuer_file": {
      summary: "El certificado de la autoridad que lo firmó, en PEM, y nada más.",
    },
    "clients[].issuer_and_serial_number.serial_number": {
      summary: "El número de serie del certificado, en hexadecimal, con `:` o sin ellos.",
    },
    "clients[].issuer_and_subject_of": {
      summary:
        "Todos los certificados con el sujeto y la autoridad del que hay en este fichero, en PEM.",
    },
    "clients[].operations": {
      summary: "Las operaciones que puede pedir.",
      without: "No puede pedir nada.",
    },
    "clients[].operations[]": {
      summary: "Una operación, por su nombre en el JSON de KMIP.",
    },
    "clients[].console": {
      summary: "Lo que puede hacer en esta consola.",
      values: {
        look: "Ver todo lo que muestra la consola. No cambia nada del servidor.",
        change: "Cambiar también el servidor, si `console.allow_changes` es `true`.",
      },
      without: "No tiene la consola.",
    },
    "clients[].process_with_keys": {
      summary: "Los estados distintos de Active en los que todavía puede descifrar con sus claves.",
      without: "Solo usa claves que están en Active.",
    },
    "clients[].process_with_keys[]": {
      summary: "Un estado de una clave.",
      values: {
        Deactivated: "Ya ha pasado su tiempo de uso.",
        Compromised: "Puede que la tenga alguien más.",
      },
    },
    "clients[].users": {
      summary: "Los usuarios del cliente.",
      without: "Al cliente no se le pide contraseña.",
    },
    "clients[].users[]": {
      summary: "Un usuario del cliente.",
    },
    "clients[].users[].name": {
      summary: "Lo que el cliente envía como Username.",
    },
    "clients[].users[].password_hash": {
      summary: "El hash de su contraseña. Nunca la contraseña.",
    },
    "clients[].kmip_users": {
      summary: "Con KMIP 3.0 se pueden crear usuarios del cliente.",
      without: "No se puede crear ningún usuario.",
    },
    "clients[].kmip_users.groups": {
      summary: "Lo que pueden hacer los usuarios que se creen, según su grupo.",
      without: "No pueden hacer nada.",
    },
    "clients[].kmip_users.groups[]": {
      summary: "Lo que pueden pedir los usuarios de un grupo.",
    },
    "clients[].kmip_users.groups[].name": {
      summary: "El Name de un grupo de KMIP.",
    },
    "clients[].kmip_users.groups[].operations": {
      summary: "Lo que puede pedir un usuario de ese grupo.",
      without: "No puede pedir nada.",
    },
    "clients[].kmip_users.groups[].operations[]": {
      summary: "Una operación, por su nombre en el JSON de KMIP.",
    },
    denied_certificates: {
      summary: "Los certificados que no consiguen nada, sean del cliente que sean.",
      title: "Un certificado robado",
      without: "No se deniega ninguno.",
    },
    "denied_certificates[]": {
      summary: "Un certificado que se deniega.",
    },
    "denied_certificates[](certificate)": {
      summary: "Qué certificado es.",
      title: "Certificado",
    },
    "denied_certificates[].issuer_and_serial_number": {
      summary: "El certificado con ese número que firmó una autoridad.",
    },
    "denied_certificates[].issuer_and_serial_number.issuer_file": {
      summary: "El certificado de la autoridad que lo firmó, en PEM, y nada más.",
    },
    "denied_certificates[].issuer_and_serial_number.serial_number": {
      summary: "El número de serie del certificado, en hexadecimal, con `:` o sin ellos.",
    },
    "denied_certificates[].certificate_sha256": {
      summary: "El certificado con ese SHA-256.",
    },
    catalogue: {
      summary: "El PostgreSQL en el que el servidor guarda todo menos las claves.",
      title: "PostgreSQL",
    },
    "catalogue.host": {
      summary: "El nombre o la dirección de PostgreSQL, o la carpeta de su socket de Unix.",
    },
    "catalogue.port": {
      summary: "Su puerto.",
    },
    "catalogue.database": {
      summary: "La base de datos.",
    },
    "catalogue.user": {
      summary: "El rol con el que se conecta el servidor.",
    },
    "catalogue.password_file": {
      summary: "Un fichero con la contraseña del rol y nada más, en una línea.",
    },
    "catalogue.schema": {
      summary: "El esquema del catálogo, que se crea si no existe.",
    },
    "catalogue.ca_file": {
      summary: "Las autoridades que pueden haber firmado el certificado de PostgreSQL, en PEM.",
      without: "Solo las del sistema.",
    },
    "catalogue.connect_timeout_seconds": {
      summary: "Cuánto puede tardar en conectarse.",
    },
    "catalogue.statement_timeout_seconds": {
      summary: "Cuánto puede tardar PostgreSQL en una sentencia.",
    },
    "catalogue.idle_connections": {
      summary: "Cuántas conexiones se quedan abiertas cuando nadie las usa.",
    },
    "catalogue.new_timeline_is_a_restore": {
      summary:
        "Si un PostgreSQL que empezó otra línea de tiempo se toma por uno que volvió a una copia.",
    },
    plugin: {
      summary: "Lo que guarda las claves. Un servidor tiene exactamente uno.",
      title: "Dónde están las claves",
    },
    "plugin.name": {
      summary: "El plugin, por el nombre que se da a sí mismo.",
      values: {
        software: "Guarda él mismo las claves, selladas dentro del catálogo.",
        kmip: "Las guarda en otro servidor KMIP.",
      },
    },
    "plugin.process": {
      summary: "Dónde está el plugin, si funciona en un proceso propio.",
      without: "El plugin está dentro del servidor.",
    },
    "plugin.process.socket": {
      summary: "La ruta del socket del plugin, en una carpeta solo para él.",
    },
    "plugin.process.user_id": {
      summary: "El número del usuario con el que funciona el plugin.",
    },
    "plugin.libraries_sha256": {
      summary: "Las bibliotecas ajenas que puede cargar el plugin, por el SHA-256 de cada una.",
      without: "Nadie las comprueba.",
    },
    "plugin.libraries_sha256[]": {
      summary: "El SHA-256 de una biblioteca.",
    },
    "plugin.max_message_bytes": {
      summary: "El máximo de datos de una llamada, aunque el plugin diga que admite más.",
    },
    "plugin.max_concurrent": {
      summary: "El máximo de llamadas a la vez, aunque el plugin diga que admite más.",
    },
    "plugin.timeout_seconds": {
      summary: "Cuánto puede tardar una llamada al plugin, contando lo que espera su turno.",
    },
    "plugin.may_destroy_later": {
      summary:
        "Si se ofrece Destroy con un backend que borra una clave algún tiempo después de pedírselo.",
    },
    "plugin.backend": {
      summary:
        "El backend en el que están las claves del catálogo, por el nombre que se da a sí mismo.",
      without: "El servidor no arranca con otro backend que el que ha tenido.",
    },
    "plugin.settings": {
      summary: "Los ajustes del plugin.",
      without: "Al plugin no se le da ninguno.",
    },
    "plugin.settings(process)": {
      summary: "Los ajustes del plugin, que son cosa suya.",
      without: "Al plugin no se le da ninguno.",
    },
    "plugin.settings(software)": {
      summary:
        "Los ajustes del plugin de software, que guarda él mismo las claves, selladas dentro del catálogo.",
    },
    "plugin.settings(software).master_keys": {
      summary: "Las claves maestras con las que abre las claves.",
    },
    "plugin.settings(software).master_keys[]": {
      summary: "Una clave maestra.",
    },
    "plugin.settings(software).master_keys[].number": {
      summary: "Su número.",
    },
    "plugin.settings(software).master_keys[].file": {
      summary: "El fichero que la tiene, que crea `kmipkit-server create-master-key`.",
    },
    "plugin.settings(software).seal_with": {
      summary: "El número de la clave maestra que sella las claves nuevas.",
    },
    "plugin.settings(software).max_concurrent": {
      summary: "Cuántas llamadas atiende a la vez.",
    },
    "plugin.settings(software).max_message_bytes": {
      summary: "Los datos más grandes de una llamada.",
    },
    "plugin.settings(software).max_streams": {
      summary: "Cuántos datos largos por partes puede haber a medias a la vez.",
    },
    "plugin.settings(software).stream_idle_seconds": {
      summary: "Cuánto espera la parte siguiente de unos datos largos.",
    },
    "plugin.settings(kmip)": {
      summary: "Los ajustes del puente KMIP, que guarda las claves en otro servidor KMIP.",
    },
    "plugin.settings(kmip).host": {
      summary: "El nombre o la dirección del otro servidor.",
    },
    "plugin.settings(kmip).port": {
      summary: "Su puerto, el de KMIP en TTLV sobre TLS.",
    },
    "plugin.settings(kmip).server_name": {
      summary: "El nombre que tiene que tener su certificado, si no es `host`.",
      without: "Es `host`.",
    },
    "plugin.settings(kmip).server_ca_file": {
      summary: "Las autoridades que pueden haber firmado su certificado, en PEM.",
    },
    "plugin.settings(kmip).certificate_file": {
      summary: "El certificado de este servidor para el otro, en PEM, con su cadena.",
    },
    "plugin.settings(kmip).key_file": {
      summary: "Su clave privada, en PEM.",
    },
    "plugin.settings(kmip).profile": {
      summary: "Lo que se sabe del otro servidor, como `producto/versión`.",
      without: "Se supone que sigue el estándar.",
    },
    "plugin.settings(kmip).connections": {
      summary: "Cuántas llamadas atiende a la vez, cada una con una conexión.",
    },
    "plugin.settings(kmip).connect_seconds": {
      summary: "Cuánto puede tardar en abrirse una conexión.",
    },
    "plugin.settings(kmip).max_message_bytes": {
      summary: "Los datos más grandes de una llamada.",
    },
    "plugin.settings(kmip).max_streams": {
      summary: "Cuántos datos largos puede haber a medias a la vez, de todos los clientes.",
    },
    "plugin.settings(kmip).stream_idle_seconds": {
      summary: "Cuánto espera la parte siguiente de unos datos largos.",
    },
    "plugin.settings(kmip).oaep_hashes": {
      summary:
        "Los hashes con los que el otro servidor deshace RSA-OAEP, si usa el mismo para los datos y para la máscara, y no admite etiqueta.",
      without:
        "El servidor cifra de cualquier manera, y lo que el otro no sabe deshacer se pierde.",
    },
    "plugin.settings(kmip).oaep_hashes[]": {
      summary: "Un hash.",
      values: {
        "SHA-1": "El que KMIP toma para la máscara cuando nadie lo dice.",
        "SHA-224": "SHA-2 de 224 bits.",
        "SHA-256": "SHA-2 de 256 bits.",
        "SHA-384": "SHA-2 de 384 bits.",
        "SHA-512": "SHA-2 de 512 bits.",
      },
    },
    "plugin.settings(kmip).identity": {
      summary: "El nombre del otro servidor, el mismo en todos los nodos.",
      without: "Es `host` y `port`.",
    },
    "plugin.settings(other)": {
      summary: "Los ajustes del plugin, que son cosa suya.",
      without: "Al plugin no se le da ninguno.",
    },
    journal: {
      summary: "Lo que termina las operaciones que quedaron a medias.",
      title: "Lo que quedó a medias",
    },
    "journal.interval_seconds": {
      summary: "Cada cuánto trabaja su tarea.",
    },
    "journal.look_for_seconds": {
      summary: "Cuánto tiempo busca una clave después de una creación que nadie sabe cómo acabó.",
    },
    compare: {
      summary: "La comparación del catálogo con lo que tiene el backend.",
      title: "La búsqueda de claves perdidas",
    },
    "compare.interval_seconds": {
      summary: "Cada cuánto, desde el final de una hasta el principio de la siguiente.",
    },
    "compare.confirm_after_seconds": {
      summary:
        "Cuánto después de que un backend diga que no tiene una clave se le vuelve a preguntar.",
    },
    locate: {
      summary: "Cuánto responde una búsqueda.",
      title: "Cuánto responde una búsqueda",
    },
    "locate.maximum_items": {
      summary: "El máximo de identificadores con los que responde un Locate.",
    },
    "locate.count_up_to": {
      summary: "Hasta cuántos objetos cuenta una búsqueda para decir cuántos hay.",
    },
    "locate.maximum_attributes": {
      summary: "El máximo de atributos que nombra un Locate.",
    },
    audit: {
      summary: "La clave de la auditoría, y a dónde se envía.",
      title: "La clave de la auditoría, y a dónde se envía",
    },
    "audit.key_file": {
      summary: "Un fichero con la clave de la cadena, 64 dígitos hexadecimales.",
      without: "La cadena no tiene clave.",
    },
    "audit.send_to": {
      summary: "A dónde se envía además cada línea: un fichero, o `stdout`.",
      values: { stdout: "La salida estándar, que no tiene nada más." },
      without: "Las líneas solo están en el catálogo.",
    },
    "audit.refuse_after_seconds": {
      summary:
        "Durante cuánto tiempo pueden no enviarse las líneas antes de que el servidor deje de hacer operaciones.",
      without: "El servidor sigue, y lo dice en su registro y en su estado.",
    },
    objects: {
      summary: "Lo que recibe cada objeto, y cuánto puede tener.",
      title: "Lo que recibe cada objeto, y cuánto puede tener",
    },
    "objects.lease_time_seconds": {
      summary: "El Lease Time de todos los objetos que se creen desde entonces.",
    },
    "objects.max_attributes": {
      summary: "El máximo de atributos que puede tener un objeto.",
    },
    "objects.max_attribute_bytes": {
      summary: "El máximo de bytes que pueden ocupar juntos los atributos de un objeto.",
    },
    "objects.set_defaults": {
      summary: "Si se hace la operación Set Defaults, y se usa lo que dejó.",
    },
    streams: {
      summary: "Los datos que llegan en varias peticiones, que entre una y otra están en memoria.",
      title: "Datos en varias peticiones",
    },
    "streams.max_bytes": {
      summary: "El máximo de datos de uno de ellos, entre todas sus peticiones.",
    },
    "streams.idle_timeout_seconds": {
      summary: "Cuánto espera su petición siguiente.",
    },
    "streams.max_per_client": {
      summary: "Cuántos puede tener a medias un cliente.",
    },
    key_pairs: {
      summary: "Lo que puede pedir Create Key Pair.",
      title: "Lo que puede pedir Create Key Pair",
    },
    "key_pairs.rsa_max_bits": {
      summary: "La clave RSA más grande que puede encargar un cliente.",
    },
    signatures: {
      summary: "Lo que se verifica.",
      title: "Lo que se verifica",
    },
    "signatures.verify_sha1": {
      summary:
        "Si se verifica una firma hecha con SHA-1. No se hace ninguna, diga lo que diga esto.",
    },
    hash: {
      summary: "Con qué calcula la operación Hash, además de con SHA-2 y SHA-3.",
      title: "Con qué calcula Hash",
    },
    "hash.sha1": {
      summary: "Si calcula con SHA-1.",
    },
    "hash.md5": {
      summary: "Si calcula con MD5.",
    },
    random: {
      summary: "Lo que da RNG Retrieve.",
      title: "Lo que da RNG Retrieve",
    },
    "random.max_bytes": {
      summary: "El máximo de bytes que da un RNG Retrieve.",
    },
    status_socket: {
      summary:
        "La ruta de un socket de Unix que crea el servidor, y que dice si puede dar servicio.",
      title: "Si puede dar servicio",
      without: "No hay socket, y no se puede aceptar un catálogo restaurado de una copia.",
    },
    metrics: {
      summary: "Números para Prometheus, por HTTP sin cifrar.",
      title: "Números para Prometheus",
      without: "No se dan a nadie por HTTP.",
    },
    "metrics.address": {
      summary: "La dirección IP y el puerto en los que se dan, en `/metrics`.",
    },
    "metrics.beyond_this_machine": {
      summary: "Si la dirección puede ser una a la que llegan otras máquinas.",
    },
    console: {
      summary: "Esta consola, en una dirección propia.",
      title: "Esta consola",
      without: "No hay consola.",
    },
    "console.address": {
      summary: "La dirección y el puerto de la consola, sobre TLS.",
    },
    "console.session_idle_seconds": {
      summary: "Cuánto dura una sesión en la que no se pide nada.",
    },
    "console.session_longest_seconds": {
      summary: "Cuánto dura como mucho una sesión.",
    },
    "console.sessions_per_user": {
      summary: "Las sesiones de un usuario abiertas a la vez.",
    },
    "console.max_sessions": {
      summary: "Las sesiones abiertas a la vez, de todos.",
    },
    "console.allow_changes": {
      summary: "Si la consola puede cambiar cosas, y no solo mirar.",
    },
    "console.kmip": {
      summary: "Si la consola puede pedir operaciones de KMIP.",
    },
    "console.kmip_secret_material": {
      summary: "Si una clave secreta puede llegar al navegador sin envolver.",
    },
    log_level: {
      summary: "Cuánto escribe el servidor en su registro.",
      title: "Cuánto se registra",
      values: {
        off: "Nada.",
        error: "Lo que falla y alguien tiene que mirar.",
        warn: "También a quién se rechazó en la puerta, y en qué no coinciden el catálogo y el backend.",
        info: "También qué se rechazó y por qué, y cada operación que resuelve el diario.",
        debug: "También cada conexión, cada petición y cada llamada al plugin.",
        trace: "Todo.",
      },
    },
  },
  state: {
    Active: "Activo",
    Compromised: "Comprometido",
    Deactivated: "Desactivado",
    Destroyed: "Destruido",
    DestroyedCompromised: "Destruido y comprometido",
    PreActive: "Todavía no activo",
  },
  task: {
    adoption: "La incorporación de claves del backend",
    audit_verification: "La comprobación de la cadena de auditoría",
    comparison: "La comparación del catálogo con el backend",
  },
  verification: {
    broken: "Rota",
    fits: "Es correcta",
    never: "Nunca se ha comprobado",
    running: "Comprobándose",
    unread: "No se ha leído hasta el final",
  },
};
