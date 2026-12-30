import type { Help } from "./help";

/** In Spanish, each help of the server beside the English that it translates. */
export const es: Help = {
  // In the order of the description. The names of the fields are not said again: they are the label.
  kmip: {
    Create: [
      "Makes a symmetric key, or a secret, on the server.",
      "Crea en el servidor una clave simétrica o un secreto.",
    ],
    "Create.request.ObjectType": ["Object Type: what to create.", "Qué se crea."],
    "Create.request.Attributes": [
      "Attributes of the new object (algorithm, length, usage, name...).",
      "Los atributos del objeto nuevo: algoritmo, longitud, usos, nombre…",
    ],
    "Create.request.ProtectionStorageMasks": [
      "Protection Storage Masks: the acceptable ways of protecting the object in storage, any of which the server may use.",
      "Las maneras aceptables de proteger el objeto donde se guarda: el servidor puede usar cualquiera de ellas.",
    ],
    "Create.response.ObjectType": [
      "Object Type of the object created.",
      "El tipo del objeto creado.",
    ],
    "Create.response.UniqueIdentifier": [
      "Unique Identifier of the object created.",
      "El identificador del objeto creado.",
    ],
    CreateKeyPair: [
      "Makes a public and a private key on the server.",
      "Crea en el servidor una clave pública y su clave privada.",
    ],
    "CreateKeyPair.request.CommonAttributes": [
      "Common Attributes: for both keys.",
      "Los atributos de las dos claves.",
    ],
    "CreateKeyPair.request.CommonProtectionStorageMasks": [
      "Common Protection Storage Masks: acceptable storage protections for both keys.",
      "Las maneras aceptables de proteger las dos claves donde se guardan.",
    ],
    "CreateKeyPair.request.Seed": [
      "Seed to generate the keys from, for algorithms that allow it. KMIP 3.0.",
      "La semilla con la que se generan las claves, en los algoritmos que lo permiten. KMIP 3.0.",
    ],
    "CreateKeyPair.response.PrivateKeyUniqueIdentifier": [
      "Private Key Unique Identifier of the new private key.",
      "El identificador de la clave privada nueva.",
    ],
    "CreateKeyPair.response.PublicKeyUniqueIdentifier": [
      "Public Key Unique Identifier of the new public key.",
      "El identificador de la clave pública nueva.",
    ],
    Register: [
      "Stores on the server an object the program already has.",
      "Guarda en el servidor un objeto que ya tiene el cliente.",
    ],
    "Register.request.ObjectType": ["Object Type of the object.", "El tipo del objeto."],
    "Register.request.Attributes": [
      "Attributes to give the object.",
      "Los atributos que recibe el objeto.",
    ],
    "Register.request.@object": ["The object.", "El objeto."],
    "Register.request.ProtectionStorageMasks": [
      "Protection Storage Masks: the acceptable ways of protecting the object in storage, any of which the server may use.",
      "Las maneras aceptables de proteger el objeto donde se guarda: el servidor puede usar cualquiera de ellas.",
    ],
    "Register.response.UniqueIdentifier": [
      "Unique Identifier of the object registered.",
      "El identificador del objeto registrado.",
    ],
    ReKey: [
      "Replaces a symmetric key with a new one that has its attributes.",
      "Sustituye una clave simétrica por una nueva con los mismos atributos.",
    ],
    "ReKey.request.UniqueIdentifier": [
      "Unique Identifier of the key to replace. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave que se sustituye.",
    ],
    "ReKey.request.Offset": [
      "Offset: seconds between the Initial Date and the Activation Date of the new key.",
      "El tiempo entre la Initial Date y la Activation Date de la clave nueva.",
    ],
    "ReKey.request.Attributes": [
      "Attributes for the new key that differ from the old one.",
      "Los atributos de la clave nueva que son distintos de los de la antigua.",
    ],
    "ReKey.request.ProtectionStorageMasks": [
      "Protection Storage Masks: the acceptable ways of protecting the new object in storage, any of which the server may use.",
      "Las maneras aceptables de proteger el objeto nuevo donde se guarda: el servidor puede usar cualquiera de ellas.",
    ],
    "ReKey.response.UniqueIdentifier": [
      "Unique Identifier of the new key.",
      "El identificador de la clave nueva.",
    ],
    Locate: [
      "Finds the objects whose attributes match.",
      "Busca los objetos que tienen ciertos atributos.",
    ],
    "Locate.request.MaximumItems": [
      "Maximum Items: return at most this many identifiers.",
      "El máximo de identificadores que se devuelven.",
    ],
    "Locate.request.OffsetItems": [
      "Offset Items: skip this many matches first.",
      "Cuántos de los encontrados se saltan antes de empezar.",
    ],
    "Locate.request.StorageStatusMask": [
      "Storage Status Mask: search online objects, archived ones, destroyed ones or any combination (online only, if absent).",
      "Se buscan objetos en línea, archivados, destruidos o de varias de estas clases. Si no se dice, solo los que están en línea.",
    ],
    "Locate.request.ObjectClassMask": [
      "Object Class Mask: which classes of object to search (user objects only, if absent). KMIP 3.0.",
      "En qué clases de objetos se busca. Si no se dice, solo en los de los usuarios. KMIP 3.0.",
    ],
    "Locate.request.Attributes": [
      "Attributes an object must have to match; all objects match if empty.",
      "Los atributos que tiene que tener un objeto para que se encuentre. Si no hay ninguno, se encuentran todos.",
    ],
    "Locate.response.LocatedItems": [
      "Located Items: how many objects match in total, which may be more than those returned.",
      "Cuántos objetos se han encontrado en total, que pueden ser más que los devueltos.",
    ],
    "Locate.response.UniqueIdentifier": [
      "Unique Identifier of each object found.",
      "El identificador de cada objeto encontrado.",
    ],
    Check: [
      "Asks whether an object may be used in a given way, without using it.",
      "Pregunta si un objeto se puede usar de cierta manera, sin usarlo.",
    ],
    "Check.request.UniqueIdentifier": [
      "Unique Identifier of the object to check. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se comprueba.",
    ],
    "Check.request.UsageLimitsCount": [
      "Usage Limits Count: the amount of usage the client intends.",
      "Cuánto piensa usarlo el cliente.",
    ],
    "Check.request.CryptographicUsageMask": [
      "Cryptographic Usage Mask: the uses the client intends.",
      "Para qué piensa usarlo el cliente.",
    ],
    "Check.request.LeaseTime": [
      "Lease Time the client wants, in seconds.",
      "Durante cuánto tiempo quiere usarlo el cliente.",
    ],
    "Check.response.UniqueIdentifier": [
      "Unique Identifier of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied.",
      "El identificador del objeto, si se permite ese uso. Si no se permite, falta, y los otros campos dicen qué se ha denegado.",
    ],
    "Check.response.UsageLimitsCount": [
      "Usage Limits Count: returned if the amount asked for is not available.",
      "Está si no queda la cantidad que se ha pedido.",
    ],
    "Check.response.CryptographicUsageMask": [
      "Cryptographic Usage Mask: returned if the uses asked for are not all allowed.",
      "Está si no se permiten todos los usos que se han pedido.",
    ],
    "Check.response.LeaseTime": [
      "Lease Time: returned if the lease asked for is too long.",
      "Está si el tiempo que se ha pedido es demasiado largo.",
    ],
    Get: [
      "Returns an object, with its key, in the clear or wrapped.",
      "Devuelve un objeto, con su clave, en claro o envuelta.",
    ],
    "Get.request.UniqueIdentifier": [
      "Unique Identifier of the object to return. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se devuelve.",
    ],
    "Get.request.KeyFormatType": [
      "Key Format Type: the format to return the key in.",
      "El formato en el que se devuelve la clave.",
    ],
    "Get.request.KeyWrapType": [
      "Key Wrap Type: whether to return a wrapped key as it was registered or unwrapped.",
      "Si una clave envuelta se devuelve como se registró o desenvuelta.",
    ],
    "Get.request.KeyCompressionType": [
      "Key Compression Type, for elliptic curve public keys.",
      "Para claves públicas de curva elíptica.",
    ],
    "Get.request.KeyWrappingSpecification": [
      "Key Wrapping Specification: wrap the key before returning it.",
      "Con qué se envuelve la clave antes de devolverla.",
    ],
    "Get.response.ObjectType": ["Object Type of the object.", "El tipo del objeto."],
    "Get.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    "Get.response.@object": ["The object.", "El objeto."],
    GetAttributes: ["Returns attributes of an object.", "Devuelve atributos de un objeto."],
    "GetAttributes.request.UniqueIdentifier": [
      "Unique Identifier of the object whose attributes are wanted. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto del que se quieren los atributos.",
    ],
    "GetAttributes.request.AttributeReference": [
      "Attribute Reference: the attributes wanted; all of them if empty.",
      "Los atributos que se quieren. Si no hay ninguno, todos.",
    ],
    "GetAttributes.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    "GetAttributes.response.Attributes": [
      "Attributes: those of the requested attributes that the object has.",
      "Los atributos pedidos que tiene el objeto.",
    ],
    GetAttributeList: [
      "Returns which attributes an object has, without their values.",
      "Devuelve qué atributos tiene un objeto, sin sus valores.",
    ],
    "GetAttributeList.request.UniqueIdentifier": [
      "Unique Identifier of the object whose attributes are listed. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto del que se enumeran los atributos.",
    ],
    "GetAttributeList.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    "GetAttributeList.response.AttributeReference": [
      "Attribute Reference: the attributes the object has.",
      "Los atributos que tiene el objeto.",
    ],
    AddAttribute: [
      "Gives an object an attribute it does not have, or one more value.",
      "Le pone a un objeto un atributo que no tiene, o un valor más.",
    ],
    "AddAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to add the attribute to. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto al que se añade el atributo.",
    ],
    "AddAttribute.request.NewAttribute": [
      "New Attribute: the attribute to add.",
      "El atributo que se añade.",
    ],
    "AddAttribute.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    ModifyAttribute: ["Changes one value of an attribute.", "Cambia un valor de un atributo."],
    "ModifyAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to modify. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se modifica.",
    ],
    "ModifyAttribute.request.CurrentAttribute": [
      "Current Attribute: the value to replace, needed when the attribute has several.",
      "El valor que se sustituye. Hace falta cuando el atributo tiene varios.",
    ],
    "ModifyAttribute.request.NewAttribute": ["New Attribute: the new value.", "El valor nuevo."],
    "ModifyAttribute.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    DeleteAttribute: [
      "Removes an attribute, or one of its values.",
      "Quita un atributo, o uno de sus valores.",
    ],
    "DeleteAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to delete the attribute from. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto al que se le quita el atributo.",
    ],
    "DeleteAttribute.request.CurrentAttribute": [
      "Current Attribute: the attribute and value to delete.",
      "El atributo y el valor que se quitan.",
    ],
    "DeleteAttribute.request.AttributeReference": [
      "Attribute Reference: the attribute to delete, with all its values.",
      "El atributo que se quita, con todos sus valores.",
    ],
    "DeleteAttribute.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    GetUsageAllocation: [
      "Reserves part of what a key may still be used for.",
      "Reserva una parte de lo que todavía se puede usar una clave.",
    ],
    "GetUsageAllocation.request.UniqueIdentifier": [
      "Unique Identifier of the object whose usage is reserved. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto del que se reserva el uso.",
    ],
    "GetUsageAllocation.request.UsageLimitsCount": [
      "Usage Limits Count: the amount to reserve, in the units of the object's Usage Limits.",
      "La cantidad que se reserva, en las unidades de los Usage Limits del objeto.",
    ],
    "GetUsageAllocation.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    Activate: ["Lets an object be used.", "Permite que un objeto se empiece a usar."],
    "Activate.request.UniqueIdentifier": [
      "Unique Identifier of the object to activate. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se activa.",
    ],
    "Activate.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    Revoke: [
      "Takes an object out of use, with the reason.",
      "Retira un objeto del uso, con el motivo.",
    ],
    "Revoke.request.UniqueIdentifier": [
      "Unique Identifier of the object to revoke. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se revoca.",
    ],
    "Revoke.request.RevocationReason": [
      "Revocation Reason. Required in KMIP 2.x.",
      "El motivo. Es obligatorio en KMIP 2.x.",
    ],
    "Revoke.request.CompromiseOccurrenceDate": [
      "Compromise Occurrence Date: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch.",
      "Cuándo se comprometió la clave, si ese es el motivo y se sabe.",
    ],
    "Revoke.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    Destroy: [
      "Destroys the key of an object; its attributes stay.",
      "Destruye la clave de un objeto. Sus atributos se quedan.",
    ],
    "Destroy.request.UniqueIdentifier": [
      "Unique Identifier of the object to destroy. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se destruye.",
    ],
    "Destroy.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    Query: [
      "Asks what the server supports and who it is.",
      "Pregunta qué admite el servidor, y quién es.",
    ],
    "Query.request.QueryFunction": [
      "Query Function, once for each thing asked.",
      "Lo que se pregunta.",
    ],
    "Query.request.ObjectGroups": [
      "Object Groups: answer for the members of these groups only.",
      "Se responde solo para los miembros de estos grupos.",
    ],
    "Query.response.Operation": [
      "Operation, once for each one supported.",
      "Las operaciones que hace el servidor.",
    ],
    "Query.response.ObjectType": [
      "Object Type, once for each one supported.",
      "Los tipos de objeto que admite el servidor.",
    ],
    "Query.response.VendorIdentification": [
      "Vendor Identification: who made the server.",
      "Quién ha hecho el servidor.",
    ],
    "Query.response.ApplicationNamespace": [
      "Application Namespace, once for each one supported.",
      "Los Application Namespace que admite el servidor.",
    ],
    "Query.response.ExtensionInformation": [
      "Extension Information, once for each extension.",
      "Las extensiones que tiene el servidor.",
    ],
    "Query.response.AttestationType": [
      "Attestation Type, once for each one supported.",
      "Los tipos de atestación que admite el servidor.",
    ],
    "Query.response.RNGParameters": [
      "RNG Parameters, once for each random number generator.",
      "Los generadores de números aleatorios que tiene el servidor.",
    ],
    "Query.response.ProfileInformation": [
      "Profile Information, once for each profile.",
      "Los perfiles que cumple el servidor.",
    ],
    "Query.response.ValidationInformation": [
      "Validation Information, once for each validation.",
      "Las validaciones que tiene el servidor.",
    ],
    "Query.response.CapabilityInformation": [
      "Capability Information. KMIP 2.x allows several; KMIP 3.0 only one from a server.",
      "Lo que sabe hacer el servidor. En KMIP 2.x puede haber varias; en KMIP 3.0, un servidor da solo una.",
    ],
    "Query.response.ClientRegistrationMethod": [
      "Client Registration Method, once for each one supported.",
      "Los métodos de registro de clientes que admite el servidor.",
    ],
    "Query.response.ProtectionStorageMasks": [
      "Protection Storage Masks the server supports.",
      "Las maneras de proteger lo que guarda que admite el servidor.",
    ],
    ReKeyKeyPair: [
      "Replaces a key pair with a new one that has its attributes.",
      "Sustituye un par de claves por uno nuevo con los mismos atributos.",
    ],
    "ReKeyKeyPair.request.UniqueIdentifier": [
      "The identifier of the private key of the pair to replace. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave privada del par que se sustituye.",
    ],
    "ReKeyKeyPair.request.Offset": [
      "Offset: seconds between the Initial Date and the Activation Date of the new key pair.",
      "El tiempo entre la Initial Date y la Activation Date del par de claves nuevo.",
    ],
    "ReKeyKeyPair.request.CommonAttributes": [
      "Common Attributes: for both keys.",
      "Los atributos de las dos claves.",
    ],
    "ReKeyKeyPair.request.CommonProtectionStorageMasks": [
      "Common Protection Storage Masks: acceptable storage protections for both keys.",
      "Las maneras aceptables de proteger las dos claves donde se guardan.",
    ],
    "ReKeyKeyPair.response.PrivateKeyUniqueIdentifier": [
      "Private Key Unique Identifier of the new private key.",
      "El identificador de la clave privada nueva.",
    ],
    "ReKeyKeyPair.response.PublicKeyUniqueIdentifier": [
      "Public Key Unique Identifier of the new public key.",
      "El identificador de la clave pública nueva.",
    ],
    DiscoverVersions: [
      "Asks which KMIP versions the server speaks.",
      "Pregunta qué versiones de KMIP habla el servidor.",
    ],
    "DiscoverVersions.request.ProtocolVersion": [
      "Protocol Version: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own.",
      "Las versiones que admite quien pregunta, la preferida primero. Si no hay ninguna, el servidor responde con todas las suyas.",
    ],
    "DiscoverVersions.response.ProtocolVersion": [
      "Protocol Version: the versions the receiver supports among those asked for, its preferred one first.",
      "De las versiones por las que se pregunta, las que admite quien responde, su preferida primero.",
    ],
    Encrypt: [
      "Encrypts data with a key that stays on the server.",
      "Cifra datos con una clave que no sale del servidor.",
    ],
    "Encrypt.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave.",
    ],
    "Encrypt.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "Encrypt.request.Data": ["Data to encrypt.", "Los datos que se cifran."],
    "Encrypt.request.IVCounterNonce": [
      "IV/Counter/Nonce, if the mode needs one and the server is not asked to generate it.",
      "Hace falta si el modo necesita uno y no se le pide al servidor que lo genere.",
    ],
    "Encrypt.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "Encrypt.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "Encrypt.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "Encrypt.request.AuthenticatedEncryptionAdditionalData": [
      "Authenticated Encryption Additional Data: authenticated but not encrypted (AEAD modes).",
      "Lo que se autentica y no se cifra (modos AEAD).",
    ],
    "Encrypt.response.UniqueIdentifier": [
      "Unique Identifier of the key used. Absent if the request asked for an ephemeral result.",
      "El identificador de la clave que se ha usado. Falta si la petición pedía un resultado efímero.",
    ],
    "Encrypt.response.Data": ["Data: the ciphertext.", "El texto cifrado."],
    "Encrypt.response.IVCounterNonce": [
      "IV/Counter/Nonce the server generated, if it was asked to.",
      "El que ha generado el servidor, si se le pidió.",
    ],
    "Encrypt.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    "Encrypt.response.AuthenticatedEncryptionTag": [
      "Authenticated Encryption Tag, needed to decrypt (AEAD modes).",
      "La etiqueta, que hace falta para descifrar (modos AEAD).",
    ],
    Decrypt: [
      "Decrypts data with a key that stays on the server.",
      "Descifra datos con una clave que no sale del servidor.",
    ],
    "Decrypt.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave.",
    ],
    "Decrypt.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "Decrypt.request.Data": ["Data to decrypt.", "Los datos que se descifran."],
    "Decrypt.request.IVCounterNonce": [
      "IV/Counter/Nonce used to encrypt.",
      "El que se usó para cifrar.",
    ],
    "Decrypt.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "Decrypt.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "Decrypt.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "Decrypt.request.AuthenticatedEncryptionAdditionalData": [
      "Authenticated Encryption Additional Data given when encrypting (AEAD modes).",
      "Los datos adicionales que se dieron al cifrar (modos AEAD).",
    ],
    "Decrypt.request.AuthenticatedEncryptionTag": [
      "Authenticated Encryption Tag returned when encrypting (AEAD modes).",
      "La etiqueta que se devolvió al cifrar (modos AEAD).",
    ],
    "Decrypt.response.UniqueIdentifier": [
      "Unique Identifier of the key used. Absent if the request asked for an ephemeral result.",
      "El identificador de la clave que se ha usado. Falta si la petición pedía un resultado efímero.",
    ],
    "Decrypt.response.Data": ["Data: the plaintext.", "El texto en claro."],
    "Decrypt.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    Sign: [
      "Signs data with a private key that stays on the server.",
      "Firma datos con una clave privada que no sale del servidor.",
    ],
    "Sign.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave.",
    ],
    "Sign.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "Sign.request.Data": ["Data to sign.", "Los datos que se firman."],
    "Sign.request.DigestedData": [
      "Digested Data: the digest of the data, instead of the data.",
      "El hash de los datos, en lugar de los datos.",
    ],
    "Sign.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "Sign.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "Sign.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "Sign.response.UniqueIdentifier": [
      "Unique Identifier of the key used. Absent if the request asked for an ephemeral result.",
      "El identificador de la clave que se ha usado. Falta si la petición pedía un resultado efímero.",
    ],
    "Sign.response.SignatureData": ["Signature Data: the signature.", "La firma."],
    "Sign.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    SignatureVerify: [
      "Checks a signature with a public key of the server.",
      "Comprueba una firma con una clave pública del servidor.",
    ],
    "SignatureVerify.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave.",
    ],
    "SignatureVerify.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "SignatureVerify.request.Data": ["Data that was signed.", "Los datos que se firmaron."],
    "SignatureVerify.request.DigestedData": [
      "Digested Data: the digest of the data, instead of the data.",
      "El hash de los datos, en lugar de los datos.",
    ],
    "SignatureVerify.request.SignatureData": [
      "Signature Data: the signature to verify.",
      "La firma que se verifica.",
    ],
    "SignatureVerify.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "SignatureVerify.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "SignatureVerify.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "SignatureVerify.response.UniqueIdentifier": [
      "Unique Identifier of the key used. Absent if the request asked for an ephemeral result.",
      "El identificador de la clave que se ha usado. Falta si la petición pedía un resultado efímero.",
    ],
    "SignatureVerify.response.ValidityIndicator": [
      "Validity Indicator: valid, invalid or unknown.",
      "Si es válida, no lo es o no se sabe.",
    ],
    "SignatureVerify.response.Data": [
      "Data recovered from the signature, for signature schemes with recovery.",
      "Los datos que se recuperan de la firma, en los esquemas de firma que lo permiten.",
    ],
    "SignatureVerify.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    MAC: [
      "Computes a message authentication code with a key of the server.",
      "Calcula un código de autenticación (MAC) con una clave del servidor.",
    ],
    "MAC.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave.",
    ],
    "MAC.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "MAC.request.Data": ["Data to authenticate.", "Los datos que se autentican."],
    "MAC.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "MAC.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "MAC.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "MAC.response.UniqueIdentifier": [
      "Unique Identifier of the key used. Absent if the request asked for an ephemeral result.",
      "El identificador de la clave que se ha usado. Falta si la petición pedía un resultado efímero.",
    ],
    "MAC.response.MACData": ["MAC Data: the code.", "El código."],
    "MAC.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    MACVerify: [
      "Checks a message authentication code with a key of the server.",
      "Comprueba un código de autenticación (MAC) con una clave del servidor.",
    ],
    "MACVerify.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador de la clave.",
    ],
    "MACVerify.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "MACVerify.request.Data": ["Data that was authenticated.", "Los datos que se autenticaron."],
    "MACVerify.request.MACData": ["MAC Data: the code to verify.", "El código que se verifica."],
    "MACVerify.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "MACVerify.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "MACVerify.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "MACVerify.response.UniqueIdentifier": [
      "Unique Identifier of the key used. Absent if the request asked for an ephemeral result.",
      "El identificador de la clave que se ha usado. Falta si la petición pedía un resultado efímero.",
    ],
    "MACVerify.response.ValidityIndicator": [
      "Validity Indicator: valid, invalid or unknown.",
      "Si es válida, no lo es o no se sabe.",
    ],
    "MACVerify.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    RNGRetrieve: ["Returns random bytes of the server.", "Devuelve bytes aleatorios del servidor."],
    "RNGRetrieve.request.DataLength": ["Data Length: how many bytes.", "Cuántos bytes."],
    "RNGRetrieve.response.Data": ["Data: the random bytes.", "Los bytes aleatorios."],
    RNGSeed: [
      "Gives the server's random generator more seed.",
      "Le da más semilla al generador de números aleatorios del servidor.",
    ],
    "RNGSeed.request.Data": ["Data: the seed material.", "La semilla."],
    "RNGSeed.response.DataLength": [
      "Data Length: how many bytes of it the server used.",
      "Cuántos de sus bytes ha usado el servidor.",
    ],
    Hash: ["Computes a digest on the server.", "Calcula un hash en el servidor."],
    "Hash.request.CryptographicParameters": [
      "Cryptographic Parameters: the hashing algorithm.",
      "El algoritmo de hash.",
    ],
    "Hash.request.Data": ["Data to hash.", "Los datos de los que se calcula el hash."],
    "Hash.request.CorrelationValue": [
      "Correlation Value: continues the multi-part operation that returned this value.",
      "Continúa la operación en varias partes que devolvió este valor.",
    ],
    "Hash.request.InitIndicator": [
      "Init Indicator: this is the first request of a multi-part operation.",
      "Esta es la primera petición de una operación en varias partes.",
    ],
    "Hash.request.FinalIndicator": [
      "Final Indicator: this is the last request of a multi-part operation.",
      "Esta es la última petición de una operación en varias partes.",
    ],
    "Hash.response.Data": ["Data: the digest.", "El hash."],
    "Hash.response.CorrelationValue": [
      "Correlation Value: to give in the next request of a multi-part operation.",
      "El valor que hay que dar en la petición siguiente de una operación en varias partes.",
    ],
    Import: [
      "Stores an object with its identifier and all its attributes, as they were in another server.",
      "Guarda un objeto con su identificador y todos sus atributos, como estaban en otro servidor.",
    ],
    "Import.request.UniqueIdentifier": [
      "Unique Identifier the object must have.",
      "El identificador que tiene que tener el objeto.",
    ],
    "Import.request.ObjectType": ["Object Type of the object.", "El tipo del objeto."],
    "Import.request.ReplaceExisting": [
      "Replace Existing: replace an object with the same identifier, if there is one, instead of failing.",
      "Si ya hay un objeto con el mismo identificador, se sustituye en lugar de dar un error.",
    ],
    "Import.request.KeyWrapType": [
      "Key Wrap Type: if the key is wrapped, whether the server stores it as it is or unwraps it first.",
      "Si la clave está envuelta, dice si el servidor la guarda como está o la desenvuelve antes.",
    ],
    "Import.request.Attributes": [
      "Attributes of the object: all of them, as exported.",
      "Los atributos del objeto: todos, como se exportaron.",
    ],
    "Import.request.@object": ["The object.", "El objeto."],
    "Import.response.UniqueIdentifier": [
      "Unique Identifier of the object imported.",
      "El identificador del objeto importado.",
    ],
    Export: [
      "Returns an object with all its attributes, to move it to another server.",
      "Devuelve un objeto con todos sus atributos, para llevarlo a otro servidor.",
    ],
    "Export.request.UniqueIdentifier": [
      "Unique Identifier of the object to export. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se exporta.",
    ],
    "Export.request.KeyFormatType": [
      "Key Format Type: the format to return the key in.",
      "El formato en el que se devuelve la clave.",
    ],
    "Export.request.KeyWrapType": [
      "Key Wrap Type: whether to return a wrapped key as it was registered or unwrapped.",
      "Si una clave envuelta se devuelve como se registró o desenvuelta.",
    ],
    "Export.request.KeyCompressionType": [
      "Key Compression Type, for elliptic curve public keys.",
      "Para claves públicas de curva elíptica.",
    ],
    "Export.request.KeyWrappingSpecification": [
      "Key Wrapping Specification: wrap the key before returning it.",
      "Con qué se envuelve la clave antes de devolverla.",
    ],
    "Export.response.ObjectType": ["Object Type of the object.", "El tipo del objeto."],
    "Export.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    "Export.response.Attributes": [
      "Attributes: all those of the object.",
      "Todos los atributos del objeto.",
    ],
    "Export.response.@object": ["The object.", "El objeto."],
    Log: [
      "Writes a message in the server's log.",
      "Escribe un mensaje en el registro del servidor.",
    ],
    "Log.request.LogMessage": ["Log Message: the message.", "El mensaje."],
    Logout: ["Ends a ticket.", "Acaba con un ticket."],
    "Logout.request.Ticket": ["Ticket to invalidate.", "El ticket que deja de valer."],
    AdjustAttribute: [
      "Adds to, subtracts from or negates an attribute, without reading it.",
      "Suma o resta a un atributo, o le cambia el signo, sin leerlo.",
    ],
    "AdjustAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to adjust. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto que se ajusta.",
    ],
    "AdjustAttribute.request.AttributeReference": [
      "Attribute Reference: the attribute to adjust.",
      "El atributo que se ajusta.",
    ],
    "AdjustAttribute.request.AdjustmentType": [
      "Adjustment Type: what to do to the value.",
      "Qué se le hace al valor.",
    ],
    "AdjustAttribute.request.AdjustmentValue": [
      "Adjustment Value: by how much (one, if absent).",
      "Cuánto. Si no se dice, uno.",
    ],
    "AdjustAttribute.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    SetAttribute: [
      "Sets an attribute that has one value, whether or not it had one.",
      "Pone un atributo que tiene un solo valor, lo tuviera ya o no.",
    ],
    "SetAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to set the attribute of. None, only in KMIP 2.x, means the ID Placeholder.",
      "El identificador del objeto al que se le pone el atributo.",
    ],
    "SetAttribute.request.NewAttribute": [
      "New Attribute: the attribute and its new value.",
      "El atributo y su valor nuevo.",
    ],
    "SetAttribute.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    Interop: [
      "Tells a server under test where a test case begins and ends.",
      "Le dice a un servidor que se está probando dónde empieza y dónde acaba un caso de prueba.",
    ],
    "Interop.request.InteropFunction": [
      "Interop Function: begin, end or reset.",
      "Empezar, acabar o volver al principio.",
    ],
    "Interop.request.InteropIdentifier": [
      "Interop Identifier: the name of the test case.",
      "El nombre del caso de prueba.",
    ],
    GetConstraints: [
      "Asks what limits the server puts on the attributes of new objects.",
      "Pregunta qué límites pone el servidor a los atributos de los objetos nuevos.",
    ],
    "GetConstraints.response.Constraints": [
      "Constraints the server applies.",
      "Los límites que aplica el servidor.",
    ],
    Ping: ["Checks that the server answers.", "Comprueba que el servidor responde."],
    CreateGroup: ["Makes a group.", "Crea un grupo."],
    "CreateGroup.request.Attributes": [
      "Attributes of the new object.",
      "Los atributos del objeto nuevo.",
    ],
    "CreateGroup.response.UniqueIdentifier": [
      "Unique Identifier of the new object.",
      "El identificador del objeto nuevo.",
    ],
    Obliterate: [
      "Removes an object and everything the server knew of it.",
      "Elimina un objeto y todo lo que el servidor sabía de él.",
    ],
    "Obliterate.request.UniqueIdentifier": [
      "Unique Identifier of the object to obliterate.",
      "El identificador del objeto que se elimina.",
    ],
    CreateUser: ["Makes a user of the server.", "Crea un usuario del servidor."],
    "CreateUser.request.Attributes": [
      "Attributes of the new object.",
      "Los atributos del objeto nuevo.",
    ],
    "CreateUser.response.UniqueIdentifier": [
      "Unique Identifier of the new object.",
      "El identificador del objeto nuevo.",
    ],
    CreateCredential: [
      "Stores what a user authenticates with.",
      "Guarda con qué demuestra un usuario quién es.",
    ],
    "CreateCredential.request.CredentialType": [
      "Credential Type of the credential.",
      "El tipo de la credencial.",
    ],
    "CreateCredential.request.Attributes": [
      "Attributes to give the new object.",
      "Los atributos que recibe el objeto nuevo.",
    ],
    "CreateCredential.request.PasswordCredential": [
      "The credential: a Password Credential, Device Credential, Hashed Password Credential, OTP Credential or Certificate.",
      "La credencial: Password Credential, Device Credential, Hashed Password Credential, OTP Credential o Certificate.",
    ],
    "CreateCredential.request.DeviceCredential": [
      "The credential: a Password Credential, Device Credential, Hashed Password Credential, OTP Credential or Certificate.",
      "La credencial: Password Credential, Device Credential, Hashed Password Credential, OTP Credential o Certificate.",
    ],
    "CreateCredential.request.HashedPasswordCredential": [
      "The credential: a Password Credential, Device Credential, Hashed Password Credential, OTP Credential or Certificate.",
      "La credencial: Password Credential, Device Credential, Hashed Password Credential, OTP Credential o Certificate.",
    ],
    "CreateCredential.request.OTPCredential": [
      "The credential: a Password Credential, Device Credential, Hashed Password Credential, OTP Credential or Certificate.",
      "La credencial: Password Credential, Device Credential, Hashed Password Credential, OTP Credential o Certificate.",
    ],
    "CreateCredential.request.Certificate": [
      "The credential: a Password Credential, Device Credential, Hashed Password Credential, OTP Credential or Certificate.",
      "La credencial: Password Credential, Device Credential, Hashed Password Credential, OTP Credential o Certificate.",
    ],
    "CreateCredential.response.UniqueIdentifier": [
      "Unique Identifier of the new object.",
      "El identificador del objeto nuevo.",
    ],
    Deactivate: [
      "Ends the use of an object that is not compromised.",
      "Acaba con el uso de un objeto que no está comprometido.",
    ],
    "Deactivate.request.UniqueIdentifier": [
      "Unique Identifier of the object to deactivate.",
      "El identificador del objeto que se desactiva.",
    ],
    "Deactivate.request.DeactivationDate": [
      "Deactivation Date: when the deactivation happened, in seconds since the Unix epoch.",
      "Cuándo se desactivó.",
    ],
    "Deactivate.response.UniqueIdentifier": [
      "Unique Identifier of the object.",
      "El identificador del objeto.",
    ],
    Encapsulate: [
      "Makes a secret that only the holder of a private key can recover.",
      "Crea un secreto que solo puede recuperar quien tiene cierta clave privada.",
    ],
    "Encapsulate.request.UniqueIdentifier": [
      "Unique Identifier of the public key to encapsulate for.",
      "El identificador de la clave pública para la que se encapsula.",
    ],
    "Encapsulate.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "Encapsulate.request.Attributes": [
      "Attributes of the new secret.",
      "Los atributos del secreto nuevo.",
    ],
    "Encapsulate.response.UniqueIdentifier": [
      "Unique Identifier of the new secret data.",
      "El identificador de los datos secretos nuevos.",
    ],
    "Encapsulate.response.Data": [
      "Data: the encapsulated secret, to send to the peer.",
      "El secreto encapsulado, para enviárselo a la otra parte.",
    ],
    Decapsulate: [
      "Recovers a secret that was encapsulated for a private key.",
      "Recupera un secreto que se encapsuló para una clave privada.",
    ],
    "Decapsulate.request.UniqueIdentifier": [
      "Unique Identifier of the private key.",
      "El identificador de la clave privada.",
    ],
    "Decapsulate.request.CryptographicParameters": [
      "Cryptographic Parameters (mode, padding, hashing algorithm...); if absent, those of the key are used.",
      "El modo, el relleno, el algoritmo de hash… Si no se dicen, se usan los de la clave.",
    ],
    "Decapsulate.request.Data": [
      "Data: the encapsulated secret received from the peer.",
      "El secreto encapsulado que ha enviado la otra parte.",
    ],
    "Decapsulate.request.Attributes": [
      "Attributes of the new secret.",
      "Los atributos del secreto nuevo.",
    ],
    "Decapsulate.response.UniqueIdentifier": [
      "Unique Identifier of the new secret data.",
      "El identificador de los datos secretos nuevos.",
    ],
    DeriveKey: [
      "Makes a key or a secret from others the server has.",
      "Crea una clave o un secreto a partir de otros que tiene el servidor.",
    ],
    "DeriveKey.request.ObjectType": [
      "Object Type to create: a symmetric key or secret data.",
      "Lo que se crea: una clave simétrica o unos datos secretos.",
    ],
    "DeriveKey.request.UniqueIdentifier": [
      "Unique Identifier of each object to derive from; at least one.",
      "El identificador de cada objeto del que se deriva; uno por lo menos.",
    ],
    "DeriveKey.request.Attributes": [
      "Attributes of the new object; its length must be among them.",
      "Los atributos del objeto nuevo. Su longitud tiene que estar entre ellos.",
    ],
    "DeriveKey.response.UniqueIdentifier": [
      "Unique Identifier of the new object.",
      "El identificador del objeto nuevo.",
    ],
    CreateSplitKey: [
      "Makes a key in parts, or splits one the server has.",
      "Crea una clave en partes, o parte una que ya tiene el servidor.",
    ],
    "CreateSplitKey.request.ObjectType": [
      "Object Type to create: a split key.",
      "Qué se crea: partes de una clave.",
    ],
    "CreateSplitKey.request.UniqueIdentifier": [
      "Unique Identifier of the key to split; a new key is generated if absent.",
      "El identificador de la clave que se parte. Si no se da, la clave es nueva.",
    ],
    "CreateSplitKey.request.SplitKeyParts": ["Split Key Parts: how many parts.", "Cuántas partes."],
    "CreateSplitKey.request.SplitKeyThreshold": [
      "Split Key Threshold: how many parts rebuild the key.",
      "Cuántas partes hacen falta para tener la clave.",
    ],
    "CreateSplitKey.request.PrimeFieldSize": [
      "Prime Field Size, a big integer, for the methods that use one.",
      "Un número entero grande, para los métodos que lo usan.",
    ],
    "CreateSplitKey.request.Attributes": [
      "Attributes of the parts.",
      "Los atributos de las partes.",
    ],
    "CreateSplitKey.request.ProtectionStorageMasks": [
      "Protection Storage Masks: the acceptable ways of protecting the new object in storage, any of which the server may use.",
      "Las maneras aceptables de proteger el objeto nuevo donde se guarda: el servidor puede usar cualquiera de ellas.",
    ],
    "CreateSplitKey.response.UniqueIdentifier": [
      "Unique Identifier of each part created.",
      "El identificador de cada parte creada.",
    ],
    JoinSplitKey: [
      "Rebuilds a key or a secret from its parts.",
      "Crea la clave o el secreto que forman sus partes.",
    ],
    "JoinSplitKey.request.ObjectType": [
      "Object Type to create from the parts.",
      "Qué se crea con las partes.",
    ],
    "JoinSplitKey.request.UniqueIdentifier": [
      "Unique Identifier of each part to join; at least the threshold.",
      "El identificador de cada parte: al menos tantas como hacen falta.",
    ],
    "JoinSplitKey.request.SecretDataType": [
      "Secret Data Type, when the parts form secret data.",
      "El tipo de los datos secretos, si es eso lo que forman las partes.",
    ],
    "JoinSplitKey.request.Attributes": [
      "Attributes of the new object.",
      "Los atributos del objeto nuevo.",
    ],
    "JoinSplitKey.request.ProtectionStorageMasks": [
      "Protection Storage Masks: the acceptable ways of protecting the new object in storage, any of which the server may use.",
      "Las maneras aceptables de proteger el objeto nuevo donde se guarda: el servidor puede usar cualquiera de ellas.",
    ],
    "JoinSplitKey.response.UniqueIdentifier": [
      "Unique Identifier of the new object.",
      "El identificador del objeto nuevo.",
    ],
    "@attributes.ActivationDate": [
      "Activation Date: when the object may begin to be used.",
      "Cuándo se puede empezar a usar el objeto.",
    ],
    "@attributes.AlwaysSensitive": [
      "Always Sensitive: whether Sensitive has always been true.",
      "Si Sensitive ha sido siempre true.",
    ],
    "@attributes.CertificateLength": ["Certificate Length, in bytes.", "En bytes."],
    "@attributes.CompromiseDate": [
      "Compromise Date: when the object entered the compromised state.",
      "Cuándo pasó el objeto a estar comprometido.",
    ],
    "@attributes.CompromiseOccurrenceDate": [
      "Compromise Occurrence Date: when it was first believed compromised.",
      "Desde cuándo se cree que está comprometido.",
    ],
    "@attributes.CryptographicLength": ["Cryptographic Length, in bits.", "En bits."],
    "@attributes.CryptographicUsageMask": [
      "Cryptographic Usage Mask: what the object may be used for.",
      "Para qué se puede usar el objeto.",
    ],
    "@attributes.Extractable": [
      "Extractable: whether the key material may leave the server.",
      "Si el material de la clave puede salir del servidor.",
    ],
    "@attributes.Fresh": [
      "Fresh: whether the key material has never been given to a client.",
      "Si el material de la clave no se ha entregado nunca a un cliente.",
    ],
    "@attributes.InitialDate": [
      "Initial Date: when the object was created or registered.",
      "Cuándo se creó o se registró el objeto.",
    ],
    "@attributes.KeyValuePresent": [
      "Key Value Present: whether the server holds the key material.",
      "Si el servidor tiene el material de la clave.",
    ],
    "@attributes.DerivationObjectLink": [
      "Derivation Base Object Link (the tag table calls it Derivation Object Link).",
      "El objeto del que se derivó este.",
    ],
    "@attributes.NeverExtractable": [
      "Never Extractable: whether Extractable has always been false.",
      "Si Extractable ha sido siempre false.",
    ],
    "@attributes.OpaqueDataType": [
      "Opaque Data Type: the specification defines no values, only the extension range.",
      "La norma no define ningún valor, solo el intervalo de las extensiones.",
    ],
    "@attributes.ProcessStartDate": [
      "Process Start Date: when the key may begin to process (decrypt, unwrap) protected data.",
      "Desde cuándo se pueden procesar datos protegidos con la clave: descifrarlos o desenvolverlos.",
    ],
    "@attributes.ProtectStopDate": [
      "Protect Stop Date: when the key must stop protecting (encrypting, wrapping) data.",
      "Desde cuándo no se pueden proteger datos con la clave: ni cifrarlos ni envolverlos.",
    ],
    "@attributes.RandomNumberGenerator": [
      "Random Number Generator: the generator that made the object.",
      "El generador con el que se creó el objeto.",
    ],
    "@attributes.Sensitive": [
      "Sensitive: whether the key material must be wrapped when it leaves the server.",
      "Si el material de la clave tiene que ir envuelto cuando sale del servidor.",
    ],
    "@attributes.Attribute": [
      "A vendor attribute, in the standard Attribute structure.",
      "Un atributo de un fabricante, en la estructura Attribute de la norma.",
    ],
    "ApplicationSpecificInformation.ApplicationData": [
      "Application Data; if absent in a request, the server generates it.",
      "Si falta en una petición, los genera el servidor.",
    ],
    "CapabilityInformation.StreamingCapability": [
      "Streaming Capability: multi-part cryptographic operations.",
      "Operaciones criptográficas en varias partes.",
    ],
    "CapabilityInformation.AsynchronousCapability": [
      "Asynchronous Capability: asynchronous operations.",
      "Operaciones asíncronas.",
    ],
    "CapabilityInformation.BatchUndoCapability": [
      "Batch Undo Capability: undoing a batch that fails.",
      "Deshacer un lote que falla.",
    ],
    "CapabilityInformation.BatchContinueCapability": [
      "Batch Continue Capability: continuing a batch after a failure.",
      "Seguir con un lote después de un fallo.",
    ],
    "CapabilityInformation.UnwrapMode": [
      "Unwrap Mode: when the server unwraps the keys it is given.",
      "Cuándo desenvuelve el servidor las claves que se le dan.",
    ],
    "CapabilityInformation.DestroyAction": [
      "Destroy Action: what destroying key material does.",
      "Qué pasa al destruir el material de una clave.",
    ],
    "Certificate.CertificateValue": [
      "Certificate Value: the certificate, in the encoding of its type (DER for X.509).",
      "El certificado, en la codificación de su tipo (DER si es X.509).",
    ],
    "Constraint.ObjectTypes": [
      "Object Types the constraint applies to.",
      "Los tipos de objeto a los que se aplica el límite.",
    ],
    "Constraint.ObjectGroups": [
      "Object Groups whose members the constraint applies to.",
      "Los grupos a cuyos miembros se aplica el límite.",
    ],
    "Constraint.Attributes": ["Attributes: the values required.", "Los valores que se exigen."],
    "CryptographicDomainParameters.Qlength": [
      "Qlength: the bit length of Q, for DSA and DH.",
      "La longitud de Q en bits, para DSA y DH.",
    ],
    "CryptographicDomainParameters.RecommendedCurve": [
      "Recommended Curve, for elliptic curve keys.",
      "Para claves de curva elíptica.",
    ],
    "CryptographicParameters.RandomIV": [
      "Random IV: whether the server generates the IV.",
      "Si el servidor genera el IV.",
    ],
    "CryptographicParameters.IVLength": [
      "IV Length, in bits (96 for GCM).",
      "En bits (96 para GCM).",
    ],
    "CryptographicParameters.TagLength": [
      "Tag Length, in bytes, for authenticated encryption.",
      "En bytes, para el cifrado autenticado.",
    ],
    "CryptographicParameters.FixedFieldLength": ["Fixed Field Length, in bits.", "En bits."],
    "CryptographicParameters.InvocationFieldLength": [
      "Invocation Field Length, in bits.",
      "En bits.",
    ],
    "CryptographicParameters.CounterLength": ["Counter Length, in bits.", "En bits."],
    "CryptographicParameters.SaltLength": ["Salt Length, in bytes.", "En bytes."],
    "CryptographicParameters.MaskGenerator": [
      "Mask Generator; MGF1 if absent.",
      "Si no se dice, MGF1.",
    ],
    "CryptographicParameters.MaskGeneratorHashingAlgorithm": [
      "Mask Generator Hashing Algorithm; SHA-1 if absent.",
      "Si no se dice, SHA-1.",
    ],
    "CryptographicParameters.PSource": [
      "P Source: the encoding input P of OAEP.",
      "La entrada P de la codificación de OAEP.",
    ],
    "CryptographicParameters.TrailerField": ["Trailer Field of PSS.", "El de PSS."],
    "CryptographicParameters.ExternalMu": [
      "External Mu, for ML-DSA. KMIP 3.0.",
      "Para ML-DSA. KMIP 3.0.",
    ],
    "DefaultsInformation.ObjectDefaults": [
      "Object Defaults, once for each set of object types.",
      "Uno por cada conjunto de tipos de objeto.",
    ],
    "Digest.DigestValue": [
      "Digest Value: present if the server has the key material.",
      "Está si el servidor tiene el material de la clave.",
    ],
    "Digest.KeyFormatType": [
      "Key Format Type: the format that was hashed, for keys and secret data.",
      "El formato del que se calculó el hash, para claves y datos secretos.",
    ],
    "DerivationParameters.CryptographicParameters": [
      "Cryptographic Parameters: the pseudo-random function.",
      "La función pseudoaleatoria.",
    ],
    "DerivationParameters.DerivationData": [
      "Derivation Data: data to derive from, unless it is in secret data objects named by the request.",
      "Los datos de los que se deriva, si no están en unos datos secretos que nombre la petición.",
    ],
    "DerivationParameters.Salt": ["Salt, for PBKDF2.", "El salt, para PBKDF2."],
    "DerivationParameters.IterationCount": [
      "Iteration Count, for PBKDF2.",
      "El número de iteraciones, para PBKDF2.",
    ],
    "ExtensionInformation.ExtensionTag": [
      "Extension Tag: the tag of the item.",
      "La etiqueta (tag) del elemento.",
    ],
    "ExtensionInformation.ExtensionType": [
      "Extension Type: the item type of the item.",
      "El tipo del elemento.",
    ],
    "ExtensionInformation.ExtensionEnumeration": [
      "Extension Enumeration: the value of the item, if it is a value added to an enumeration.",
      "El valor del elemento, si es uno que se añade a una enumeración.",
    ],
    "ExtensionInformation.ExtensionAttribute": [
      "Extension Attribute: whether the item is an attribute.",
      "Si el elemento es un atributo.",
    ],
    "ExtensionInformation.ExtensionParentStructureTag": [
      "Extension Parent Structure Tag: the tag of the structure the item goes in.",
      "La etiqueta (tag) de la estructura en la que va el elemento.",
    ],
    "HashedPasswordCredential.HashedUsernamePassword": [
      "Hashed Username Password: the hash of username then password.",
      "El hash del nombre de usuario seguido de la contraseña.",
    ],
    "HashedPasswordCredential.HashedPasswordUsername": [
      "Hashed Password Username: the hash of password then username.",
      "El hash de la contraseña seguida del nombre de usuario.",
    ],
    "KeyBlock.KeyFormatType": [
      "Key Format Type: how the key material is laid out.",
      "Cómo está dispuesto el material de la clave.",
    ],
    "KeyBlock.KeyCompressionType": [
      "Key Compression Type, for elliptic curve public keys.",
      "Para claves públicas de curva elíptica.",
    ],
    "KeyBlock.KeyValue": [
      "Key Value. A server omits it when it returns only the description of a key.",
      "Un servidor no lo da cuando devuelve solo la descripción de una clave.",
    ],
    "KeyBlock.CryptographicLength": ["Cryptographic Length, in bits.", "En bits."],
    "KeyBlock.KeyWrappingData": [
      "Key Wrapping Data: present if, and only if, the key is wrapped.",
      "Está si la clave está envuelta, y solo entonces.",
    ],
    "KeyInformation.UniqueIdentifier": [
      "Unique Identifier of the key.",
      "El identificador de la clave.",
    ],
    "KeyValue.KeyMaterial": [
      "Key Material: the key. The Key Format Type says its form: a Byte String, or the structure with its name.",
      "La clave. Key Format Type dice qué forma tiene: un Byte String, o la estructura con su nombre.",
    ],
    "KeyValue.Attributes": [
      "Attributes that travel with the key; usually none.",
      "Los atributos que viajan con la clave. Lo normal es que no haya ninguno.",
    ],
    "KeyWrappingData.EncryptionKeyInformation": [
      "Encryption Key Information: the key that encrypted the key value.",
      "La clave con la que se cifró el valor de la clave.",
    ],
    "KeyWrappingData.MACSignatureKeyInformation": [
      "MAC/Signature Key Information: the key that MACed or signed it.",
      "La clave con la que se calculó su MAC o su firma.",
    ],
    "KeyWrappingData.MACSignature": [
      "MAC/Signature of the key value.",
      "El MAC o la firma del valor de la clave.",
    ],
    "KeyWrappingData.IVCounterNonce": [
      "IV/Counter/Nonce, if the wrapping method needs one.",
      "Hace falta si el método de envoltura necesita uno.",
    ],
    "KeyWrappingData.EncodingOption": [
      "Encoding Option: how the key value was encoded before wrapping (TTLV if absent).",
      "Cómo se codificó el valor de la clave antes de envolverlo. Si no se dice, en TTLV.",
    ],
    "KeyWrappingSpecification.EncryptionKeyInformation": [
      "Encryption Key Information: the key to encrypt with.",
      "La clave con la que se cifra.",
    ],
    "KeyWrappingSpecification.MACSignatureKeyInformation": [
      "MAC/Signature Key Information: the key to MAC or sign with.",
      "La clave con la que se calcula el MAC o la firma.",
    ],
    "KeyWrappingSpecification.AttributeReference": [
      "The names of the attributes to wrap together with the key material.",
      "Los nombres de los atributos que se envuelven junto con el material de la clave.",
    ],
    "KeyWrappingSpecification.EncodingOption": [
      "Encoding Option: how to encode the key value before wrapping (TTLV if absent).",
      "Cómo se codifica el valor de la clave antes de envolverlo. Si no se dice, en TTLV.",
    ],
    "ObjectDefaults.ObjectType": [
      "Object Type the defaults are for.",
      "El tipo de objeto para el que son los valores por defecto.",
    ],
    "ObjectDefaults.ObjectTypes": [
      "Object Types the defaults are for.",
      "Los tipos de objeto para los que son los valores por defecto.",
    ],
    "ObjectDefaults.Attributes": ["Attributes: the defaults.", "Los valores por defecto."],
    "ObjectDefaults.ObjectGroups": [
      "Object Groups whose members the defaults are for.",
      "Los grupos para cuyos miembros son los valores por defecto.",
    ],
    "ObjectGroups.GroupLink": ["The groups.", "Los grupos."],
    "OpaqueObject.OpaqueDataType": [
      "Opaque Data Type: the specification defines no values, only the extension range.",
      "La norma no define ningún valor, solo el intervalo de las extensiones.",
    ],
    "ProfileInformation.ServerURI": [
      "Server URI where the profile is served.",
      "El URI del servidor en el que se ofrece el perfil.",
    ],
    "ProfileInformation.ServerPort": [
      "Server Port where the profile is served.",
      "El puerto del servidor en el que se ofrece el perfil.",
    ],
    "ProtectionStorageMasks.ProtectionStorageMask": [
      "Protection Storage Mask: one acceptable way.",
      "Una de las maneras aceptables.",
    ],
    "TransparentECPublicKey.QString": [
      "Q String: the public point, as a Byte String.",
      "El punto público, como Byte String.",
    ],
    "SplitKey.SplitKeyParts": [
      "Split Key Parts: how many parts the key was split into.",
      "En cuántas partes está la clave.",
    ],
    "SplitKey.KeyPartIdentifier": [
      "Key Part Identifier: which part this is.",
      "Cuál de las partes es esta.",
    ],
    "SplitKey.SplitKeyThreshold": [
      "Split Key Threshold: how many parts rebuild the key.",
      "Cuántas partes hacen falta para tener la clave.",
    ],
    "SplitKey.PrimeFieldSize": [
      "Prime Field Size, a big integer; only for the methods that use one.",
      "Un número entero grande, solo para los métodos que lo usan.",
    ],
    "UsageLimits.UsageLimitsTotal": [
      "Usage Limits Total: the limit for the whole life of the object.",
      "El límite para toda la vida del objeto.",
    ],
    "UsageLimits.UsageLimitsCount": [
      "Usage Limits Count: what remains of it.",
      "Lo que queda del límite.",
    ],
    "VendorAttribute.VendorIdentification": [
      "Vendor Identification: letters, digits, underscores and periods.",
      "Letras, dígitos, guiones bajos y puntos.",
    ],
    "VendorAttribute.AttributeValue": [
      "Attribute Value, of any type; absent only in the Notify operation.",
      "De cualquier tipo. Solo puede faltar en la operación Notify.",
    ],
    "X_509CertificateIssuer.IssuerAlternativeName": [
      "Issuer Alternative Name, any number of them.",
      "Puede haber varios.",
    ],
    "X_509CertificateSubject.SubjectDistinguishedName": [
      "Subject Distinguished Name; may be empty.",
      "Puede estar vacío.",
    ],
    "X_509CertificateSubject.SubjectAlternativeName": [
      "Subject Alternative Name, any number of them.",
      "Puede haber varios.",
    ],
  },
  // In the order of the description.
  setting: {
    listen: {
      title: ["Where, and as whom", "Dónde, y como quién"],
      summary: [
        "Where the server listens, and as whom.",
        "Dónde escucha el servidor, y como quién.",
      ],
    },
    "listen.address": {
      summary: [
        "The address and the port of KMIP over TLS.",
        "La dirección y el puerto de KMIP sobre TLS.",
      ],
      description: [
        "5696 is the port of KMIP. A name is looked up when the server starts.",
        "5696 es el puerto de KMIP. Un nombre se resuelve cuando arranca el servidor.",
      ],
    },
    "listen.certificate_file": {
      summary: [
        "The certificate of the server, in PEM, followed by its chain.",
        "El certificado del servidor, en PEM, seguido de su cadena.",
      ],
    },
    "listen.key_file": {
      summary: [
        "The private key of the server, in PEM, not encrypted.",
        "La clave privada del servidor, en PEM y sin cifrar.",
      ],
      description: [
        "It is the key of `listen.certificate_file`.",
        "Es la clave de `listen.certificate_file`.",
      ],
    },
    "listen.client_ca_file": {
      summary: [
        "The authorities that may have signed the certificate of a client, in PEM.",
        "Las autoridades que pueden haber firmado el certificado de un cliente, en PEM.",
      ],
      description: [
        "Every client must show a certificate. A new authority waits for a restart, so a client of one is enrolled and does not get in until then.",
        "Todos los clientes tienen que mostrar un certificado. Una autoridad nueva espera a que se reinicie el servidor: un cliente suyo se puede dar de alta, pero no entra hasta entonces.",
      ],
    },
    "listen.minimum_tls_version": {
      summary: ["The oldest TLS that is spoken.", "El TLS más antiguo que se habla."],
      description: [
        "The profiles of OASIS ask for 1.3 and for its first two cipher suites, and no other: with the defaults the server announces none.",
        "Los perfiles de OASIS piden 1.3 con sus dos primeros conjuntos de cifrado, y ninguno más: con los valores por defecto el servidor no anuncia ningún perfil.",
      ],
      values: {
        "1.2": ["TLS 1.2 and TLS 1.3.", "TLS 1.2 y TLS 1.3."],
        "1.3": [
          "TLS 1.3 alone. A client that speaks no other than 1.2 cannot come in.",
          "Solo TLS 1.3. Un cliente que no hable más que 1.2 no puede entrar.",
        ],
      },
    },
    "listen.tls13_cipher_suites": {
      summary: [
        "The cipher suites of TLS 1.3, the preferred first.",
        "Los conjuntos de cifrado de TLS 1.3, el preferido primero.",
      ],
      description: ["Those of TLS 1.2 are not a setting.", "Los de TLS 1.2 no se pueden ajustar."],
    },
    "listen.tls13_cipher_suites[]": {
      summary: ["A cipher suite of TLS 1.3.", "Un conjunto de cifrado de TLS 1.3."],
      values: {
        TLS_AES_256_GCM_SHA384: ["AES-256 in GCM.", "AES-256 en GCM."],
        TLS_CHACHA20_POLY1305_SHA256: ["ChaCha20 with Poly1305.", "ChaCha20 con Poly1305."],
        TLS_AES_128_GCM_SHA256: [
          "AES-128 in GCM. The profiles of OASIS ask for a server without it.",
          "AES-128 en GCM. Los perfiles de OASIS piden un servidor sin él.",
        ],
      },
    },
    "listen.proxy_protocol_from": {
      summary: [
        "The balancers that say who connected to them, with the PROXY protocol, for both doors and the console.",
        "Los balanceadores que dicen quién se conectó a ellos, con el protocolo PROXY, para las dos puertas y la consola.",
      ],
      description: [
        "A connection from one of them must begin with the header of the PROXY protocol, version 2, and is closed if it does not. A connection from any other address is TLS from its first byte.",
        "Una conexión que viene de uno de ellos tiene que empezar con la cabecera del protocolo PROXY, versión 2, y si no, se cierra. Una que viene de cualquier otra dirección es TLS desde el primer byte.",
      ],
      warning: [
        "Name only machines that are yours, and only the balancers. Nothing proves what the header says: whoever holds a machine that is named can say any address. That lets nobody in, but it gives as many guesses of a password as wanted.",
        "Solo hay que nombrar máquinas propias, y solo los balanceadores. Nada demuestra lo que dice la cabecera: quien controle una máquina que se nombre aquí puede decir cualquier dirección. Con eso no entra nadie, pero se pueden probar tantas contraseñas como se quiera.",
      ],
      without: [
        "The address of a client is the one that connects: behind a balancer, that of the balancer.",
        "La dirección de un cliente es la que se conecta: detrás de un balanceador, la del balanceador.",
      ],
    },
    "listen.proxy_protocol_from[]": {
      summary: [
        "The address of a balancer, `10.0.0.5`, or the network where they are, `10.0.1.0/24`.",
        "La dirección de un balanceador, `10.0.0.5`, o la red en la que están, `10.0.1.0/24`.",
      ],
      description: [
        "A network is written with its first address: `10.0.1.5/24` is refused. So is one that is of every address, `0.0.0.0/0`, and an IPv4 address that is written as one of IPv6.",
        "Una red se escribe con su primera dirección: `10.0.1.5/24` se rechaza. También se rechazan la que es de todas las direcciones, `0.0.0.0/0`, y una dirección IPv4 escrita como si fuera de IPv6.",
      ],
    },
    "listen.https": {
      summary: [
        "A second door: the messages of KMIP in HTTP requests, in TTLV, JSON or XML.",
        "Una segunda puerta: los mensajes de KMIP en peticiones HTTP, en TTLV, JSON o XML.",
      ],
      description: [
        "It is another way in to the same server: the certificates, the TLS, the clients, their users, what each may do and the limits are the same.",
        "Es otra entrada al mismo servidor: los certificados, el TLS, los clientes, sus usuarios, lo que puede hacer cada uno y los límites son los mismos.",
      ],
      warning: [
        "A text takes more memory than its size while it is read: up to 8 times in JSON and 35 in XML. If not all who hold a certificate are trusted, lower `limits.max_request_bytes` and `limits.max_connections_per_client`.",
        "Mientras se lee, un texto ocupa más memoria que su tamaño: hasta 8 veces más en JSON y 35 en XML. Si no se confía en todos los que tienen un certificado, hay que bajar `limits.max_request_bytes` y `limits.max_connections_per_client`.",
      ],
      without: ["There is no door over HTTPS.", "No hay puerta por HTTPS."],
    },
    "listen.https.address": {
      summary: [
        "The address and the port, another than `listen.address`.",
        "La dirección y el puerto, distintos de los de `listen.address`.",
      ],
    },
    "listen.https.path": {
      summary: ["The path of the requests.", "La ruta de las peticiones."],
      description: [
        "The one the Profiles recommend is `/kmip`. It starts with `/`, and has no spaces and nothing beyond ASCII.",
        "La que recomiendan los perfiles es `/kmip`. Empieza por `/`, y no tiene espacios ni nada que no sea ASCII.",
      ],
    },
    "listen.https.accept_other_forms": {
      summary: [
        "Whether two forms of JSON and XML that KMIP does not define are read too.",
        "Si se leen también dos formas de JSON y de XML que KMIP no define.",
      ],
      description: [
        "A name that differs only in underscores or in upper and lower case (`SHA256` for `SHA_256`), and a hexadecimal number with fewer digits than its width (`0x8`), which other programs write. What the server writes does not change.",
        "Un nombre que solo se diferencia en los guiones bajos o en las mayúsculas (`SHA256` en lugar de `SHA_256`) y un número hexadecimal con menos dígitos de los que le corresponden (`0x8`), que es como los escriben otros programas. Lo que escribe el servidor no cambia.",
      ],
    },
    limits: {
      title: ["How much a client may take", "Cuánto puede ocupar un cliente"],
      summary: [
        "How much a client may take. With several nodes they are of each one.",
        "Cuánto puede ocupar un cliente. Si hay varios nodos, son de cada uno.",
      ],
    },
    "limits.max_connections": {
      summary: [
        "Connections open at once, those in their TLS handshake too.",
        "Las conexiones abiertas a la vez, también las que están en su negociación de TLS.",
      ],
      description: [
        "Each is a thread. One more is closed before TLS. The handshakes under way of one address are half of them at most.",
        "Cada una es un hilo. Una más se cierra antes de TLS. Las negociaciones en curso de una dirección son, como mucho, la mitad.",
      ],
    },
    "limits.max_connections_per_client": {
      summary: [
        "Connections open at once of one client.",
        "Las conexiones abiertas a la vez de un cliente.",
      ],
      description: [
        "One more is closed after the handshake.",
        "Una más se cierra después de la negociación.",
      ],
    },
    "limits.max_request_bytes": {
      summary: ["The largest request.", "La petición más grande."],
      description: [
        "A larger one is Server Limit Exceeded, and the connection is closed.",
        "A una más grande se responde Server Limit Exceeded, y la conexión se cierra.",
      ],
    },
    "limits.max_batch_items": {
      summary: ["The most items in one request.", "El máximo de elementos en una petición."],
      description: [
        "More is Server Limit Exceeded.",
        "Si hay más, se responde Server Limit Exceeded.",
      ],
    },
    "limits.max_response_bytes": {
      summary: ["The largest response.", "La respuesta más grande."],
      description: [
        "Also for a client that gives a larger Maximum Response Size, or none. What does not fit is Response Too Large, in its item.",
        "También para un cliente que da un Maximum Response Size mayor, o que no da ninguno. Si algo no cabe, su elemento es Response Too Large.",
      ],
    },
    "limits.max_depth": {
      summary: [
        "The deepest nesting of structures in a request.",
        "Hasta dónde puede haber estructuras dentro de estructuras en una petición.",
      ],
      description: [
        "Deeper is Server Limit Exceeded.",
        "Si hay más niveles, se responde Server Limit Exceeded.",
      ],
    },
    "limits.handshake_timeout_seconds": {
      summary: [
        "How long the whole TLS handshake may take.",
        "Cuánto puede tardar toda la negociación de TLS.",
      ],
    },
    "limits.idle_timeout_seconds": {
      summary: [
        "How long a connection may say nothing.",
        "Cuánto puede estar callada una conexión.",
      ],
      description: [
        "Between two requests, and between two parts of one. Then it is closed, and the client connects again.",
        "Entre dos peticiones, y entre dos partes de una. Después se cierra, y el cliente se vuelve a conectar.",
      ],
    },
    "limits.shutdown_timeout_seconds": {
      summary: [
        "How long the requests being answered have to end when the server is told to stop.",
        "Cuánto tienen para terminar las peticiones que se están contestando cuando se manda parar el servidor.",
      ],
    },
    "limits.password_failures": {
      summary: [
        "Wrong passwords in a row, of one user from one address, that bring no wait.",
        "Las contraseñas incorrectas seguidas, de un usuario desde una dirección, que no hacen esperar.",
      ],
      description: [
        "The next one brings a wait of a second, and each one after it doubles it. With several nodes each counts its own.",
        "La siguiente hace esperar un segundo, y cada una de las que vienen después dobla la espera. Si hay varios nodos, cada uno cuenta las suyas.",
      ],
    },
    "limits.password_longest_wait_seconds": {
      summary: ["The longest of those waits.", "La más larga de esas esperas."],
    },
    "limits.ticket_longest_seconds": {
      summary: [
        "The longest a ticket of Login lasts, and how long one lasts that asks for nothing.",
        "Lo máximo que dura un ticket de Login, y lo que dura el que no pide nada.",
      ],
      description: [
        "A Login that asks for more is Invalid Field.",
        "A un Login que pide más se responde Invalid Field.",
      ],
    },
    "limits.tickets_per_user": {
      summary: [
        "Tickets of one user of one client that are good at once.",
        "Los tickets de un usuario de un cliente que valen a la vez.",
      ],
      description: [
        "The next Login is Server Limit Exceeded.",
        "Al Login siguiente se responde Server Limit Exceeded.",
      ],
    },
    clients: {
      title: ["Who gets in, and what each may do", "Quién entra, y qué puede hacer cada uno"],
      summary: ["Who gets in, and what each may do.", "Quién entra, y qué puede hacer cada uno."],
      description: [
        "A certificate that is of none of them gets nothing: the connection is closed with nothing read.",
        "Un certificado que no es de ninguno de ellos no consigue nada: la conexión se cierra sin leer nada.",
      ],
      without: ["Nobody gets in.", "Nadie entra."],
    },
    "clients[]": {
      summary: [
        "A client: a certificate that was enrolled, and what it may do.",
        "Un cliente: un certificado que se ha dado de alta, y lo que puede hacer.",
      ],
    },
    "clients[].name": {
      summary: ["Its name, of your choice.", "Su nombre, el que se quiera."],
      description: [
        "It is what the log and the audit trail say, and who owns what the client creates: another name is another client, which does not see the objects of this one. It is not `(server)`, and does not start with `(users) `, which the server keeps for itself. With `kmip_users` it has 1016 bytes at most.",
        "Es lo que dicen el registro y la auditoría, y a quién pertenece lo que crea el cliente: con otro nombre es otro cliente, que no ve los objetos de este. No puede ser `(server)` ni empezar por `(users) `, que se los reserva el servidor. Con `kmip_users` tiene 1016 bytes como mucho.",
      ],
    },
    "clients[].tenant": {
      summary: [
        "The tenant it is of: it sees nothing of another.",
        "La organización a la que pertenece: no ve nada de ninguna otra.",
      ],
      description: [
        "`kmipkit-server tenant add` makes one, and a file that names one that nobody made is refused. A client that is moved to another leaves its objects behind.",
        "Una organización se crea con `kmipkit-server tenant add`, y un fichero que nombra una que nadie ha creado se rechaza. Un cliente que pasa a otra deja atrás sus objetos.",
      ],
    },
    "clients[](certificate)": {
      title: ["Certificate", "Certificado"],
      summary: ["Which certificate it is.", "Qué certificado es."],
      description: [
        "By its fingerprint unless you have a reason not to: it trusts nobody. The serial number, when you have the list of the authority and not the certificates. The subject, when certificates are renewed often by an authority that gives that subject to that client alone.",
        "Por su huella, si no hay un motivo para otra cosa: así no hay que confiar en nadie. Por el número de serie, cuando se tiene la lista de la autoridad y no los certificados. Por el sujeto, cuando los certificados los renueva a menudo una autoridad que solo le da ese sujeto a ese cliente.",
      ],
    },
    "clients[].certificate_sha256": {
      summary: [
        "That certificate and no other, by its SHA-256.",
        "Ese certificado y ningún otro, por su SHA-256.",
      ],
      description: [
        "One that renews it has another and has to be written: `openssl x509 -in client.pem -noout -fingerprint -sha256`.",
        "El que lo renueva tiene otro, y hay que escribirlo: `openssl x509 -in client.pem -noout -fingerprint -sha256`.",
      ],
    },
    "clients[].issuer_and_serial_number": {
      summary: [
        "The certificate with that number that an authority signed.",
        "El certificado con ese número que firmó una autoridad.",
      ],
      description: [
        "The authority must not give a number twice. One that renews it has to be written.",
        "La autoridad no debe dar dos veces el mismo número. El certificado que lo renueva hay que escribirlo.",
      ],
    },
    "clients[].issuer_and_serial_number.issuer_file": {
      summary: [
        "The certificate of the authority that signed it, in PEM, and nothing else.",
        "El certificado de la autoridad que lo firmó, en PEM, y nada más.",
      ],
      description: [
        "It must be one of `listen.client_ca_file`.",
        "Tiene que ser una de las de `listen.client_ca_file`.",
      ],
    },
    "clients[].issuer_and_serial_number.serial_number": {
      summary: [
        "The serial number of the certificate, in hexadecimal, with or without `:`.",
        "El número de serie del certificado, en hexadecimal, con `:` o sin ellos.",
      ],
      description: [
        "64 digits at most: `openssl x509 -in client.pem -noout -serial` says it.",
        "64 dígitos como mucho. Lo dice `openssl x509 -in client.pem -noout -serial`.",
      ],
    },
    "clients[].issuer_and_subject_of": {
      summary: [
        "Every certificate with the subject and the authority of the one in this file, in PEM.",
        "Todos los certificados con el sujeto y la autoridad del que hay en este fichero, en PEM.",
      ],
      description: [
        "Those that renew it need nothing. A stolen one is still good after it is renewed: deny it. Two clients cannot have the same subject from the same authority.",
        "Con los que lo renuevan no hay que hacer nada. Uno robado sigue valiendo después de renovarlo: hay que denegarlo. No puede haber dos clientes con el mismo sujeto de la misma autoridad.",
      ],
    },
    "clients[].operations": {
      summary: ["The operations it may ask for.", "Las operaciones que puede pedir."],
      description: [
        "What is not written is denied, and each is given by its own name: `Encrypt` does not bring `Decrypt`.",
        "Lo que no está escrito se deniega, y cada una se da por su nombre: `Encrypt` no trae consigo `Decrypt`.",
      ],
      without: ["It may ask for nothing.", "No puede pedir nada."],
    },
    "clients[].operations[]": {
      summary: [
        "An operation, by its name in the JSON of KMIP.",
        "Una operación, por su nombre en el JSON de KMIP.",
      ],
    },
    "clients[].console": {
      summary: ["What it may do in this console.", "Lo que puede hacer en esta consola."],
      description: [
        "Somebody gets in with the certificate of the client and the password of one of its `users`. What it may do to its own objects from there is in its `operations`, if `console.kmip` is `true`.",
        "Se entra con el certificado del cliente y la contraseña de uno de sus `users`. Lo que puede hacer desde ahí con sus propios objetos está en sus `operations`, si `console.kmip` es `true`.",
      ],
      warning: [
        "Whoever has the console sees the objects and the audit trail of every client, of every tenant, and the configuration. So only a client of the tenant `default` may have it.",
        "Quien tiene la consola ve los objetos y la auditoría de todos los clientes, de todas las organizaciones, y la configuración. Por eso solo la puede tener un cliente de la organización `default`.",
      ],
      without: ["It has not the console.", "No tiene la consola."],
      values: {
        look: [
          "To see everything the console shows. It changes nothing of the server.",
          "Ver todo lo que muestra la consola. No cambia nada del servidor.",
        ],
        change: [
          "To change the server too, if `console.allow_changes` is `true`.",
          "Cambiar también el servidor, si `console.allow_changes` es `true`.",
        ],
      },
    },
    "clients[].process_with_keys": {
      summary: [
        "The states other than Active in which it may still decrypt with its keys.",
        "Los estados distintos de Active en los que todavía puede descifrar con sus claves.",
      ],
      description: [
        "Never to encrypt nor to sign. It is for the extraordinary case: leave it out.",
        "Nunca para cifrar ni para firmar. Es para un caso extraordinario: lo normal es no escribirlo.",
      ],
      without: ["It uses only keys that are Active.", "Solo usa claves que están en Active."],
    },
    "clients[].process_with_keys[]": {
      summary: ["A state of a key.", "Un estado de una clave."],
      values: {
        Deactivated: ["Its time of use is over.", "Ya ha pasado su tiempo de uso."],
        Compromised: ["Somebody else may have it.", "Puede que la tenga alguien más."],
      },
    },
    "clients[].wrapped_keys": {
      summary: [
        "What it may do with wrapped keys besides asking for them.",
        "Qué puede hacer con claves envueltas además de pedirlas.",
      ],
      description: [
        "To get a key wrapped with one that is trusted, `Get` or `Export` is enough. Give `trust` to somebody who brings no keys: a key leaves only under one that is trusted, and who could trust their own would take out every key they may ask for.",
        "Para obtener una clave envuelta con otra de confianza basta con `Get` o `Export`. Da `trust` a quien no traiga claves: una clave solo sale envuelta con otra de confianza, y quien pudiera dar esa confianza a las suyas sacaría todas las claves que puede pedir.",
      ],
      without: ["It has none of the two.", "No tiene ninguno de los dos."],
      warning: [
        "Who has a key as the backend keeps it, and reaches the backend, uses the key without this server: with no permissions, no audit trail and after it was destroyed here.",
        "Quien tenga una clave tal como la guarda el backend, y llegue al backend, la usa sin este servidor: sin permisos, sin registro de auditoría y después de haberla destruido aquí.",
      ],
    },
    "clients[].wrapped_keys[]": {
      summary: ["A permission over wrapped keys.", "Un permiso sobre claves envueltas."],
      values: {
        as_kept: [
          "To get a key as the backend keeps it, and to bring one.",
          "Obtener una clave tal como la guarda el backend, y traer una.",
        ],
        trust: [
          "To say which keys are trusted to wrap others, of any client of its tenant.",
          "Decir qué claves son de confianza para envolver otras, de cualquier cliente de su inquilino.",
        ],
      },
    },
    "clients[].users": {
      summary: ["The users of the client.", "Los usuarios del cliente."],
      description: [
        "With one or more, each request has to give the name and the password of one of them, besides the certificate. A user has no permissions of its own: they are those of the client.",
        "Si hay alguno, cada petición tiene que dar el nombre y la contraseña de uno de ellos, además del certificado. Un usuario no tiene permisos propios: son los del cliente.",
      ],
      without: ["The client is asked for no password.", "Al cliente no se le pide contraseña."],
    },
    "clients[].users[]": {
      summary: ["A user of the client.", "Un usuario del cliente."],
    },
    "clients[].users[].name": {
      summary: ["What the client sends as Username.", "Lo que el cliente envía como Username."],
      description: ["It is not `(unknown)`.", "No puede ser `(unknown)`."],
    },
    "clients[].users[].password_hash": {
      summary: [
        "The hash of its password. Never the password.",
        "El hash de su contraseña. Nunca la contraseña.",
      ],
      description: [
        "It is PBKDF2 with HMAC-SHA-256, a random salt and 600000 iterations. `kmipkit-server hash-password` makes one too.",
        "Es PBKDF2 con HMAC-SHA-256, una sal aleatoria y 600000 iteraciones. También lo calcula `kmipkit-server hash-password`.",
      ],
    },
    "clients[].kmip_users": {
      summary: [
        "Users of the client can be made with KMIP 3.0.",
        "Con KMIP 3.0 se pueden crear usuarios del cliente.",
      ],
      description: [
        "Only a user of the file makes them, so the client must have one. They are in the catalogue, and what their groups may do is here.",
        "Solo los crea un usuario del fichero, así que el cliente tiene que tener alguno. Están en el catálogo, y aquí está lo que pueden hacer sus grupos.",
      ],
      warning: [
        "Whoever has the password of a user of the file can make others, which stay after it is changed.",
        "Quien tenga la contraseña de un usuario del fichero puede crear otros, que siguen ahí cuando se cambia la contraseña.",
      ],
      without: ["No user can be made.", "No se puede crear ningún usuario."],
    },
    "clients[].kmip_users.groups": {
      summary: [
        "What the users that are made may do, by their group.",
        "Lo que pueden hacer los usuarios que se creen, según su grupo.",
      ],
      description: [
        "One in no group, or in groups that are not written here, may do nothing.",
        "El que no está en ningún grupo, o solo en grupos que no están escritos aquí, no puede hacer nada.",
      ],
      without: ["They may do nothing.", "No pueden hacer nada."],
    },
    "clients[].kmip_users.groups[]": {
      summary: [
        "What the users in one group may ask for.",
        "Lo que pueden pedir los usuarios de un grupo.",
      ],
    },
    "clients[].kmip_users.groups[].name": {
      summary: ["The Name of a group of KMIP.", "El Name de un grupo de KMIP."],
    },
    "clients[].kmip_users.groups[].operations": {
      summary: [
        "What a user in that group may ask for.",
        "Lo que puede pedir un usuario de ese grupo.",
      ],
      description: [
        "Of what the client may, and none of `CreateUser`, `CreateGroup` and `CreateCredential`.",
        "Tienen que ser de las que puede pedir el cliente, y no pueden ser `CreateUser`, `CreateGroup` ni `CreateCredential`.",
      ],
      without: ["It may ask for nothing.", "No puede pedir nada."],
    },
    "clients[].kmip_users.groups[].operations[]": {
      summary: [
        "An operation, by its name in the JSON of KMIP.",
        "Una operación, por su nombre en el JSON de KMIP.",
      ],
    },
    denied_certificates: {
      title: ["A stolen certificate", "Un certificado robado"],
      summary: [
        "Certificates that get nothing, whatever client they are of.",
        "Los certificados que no consiguen nada, sean del cliente que sean.",
      ],
      description: [
        "It wins over everything in `clients`. When the file is read again, the connections that such a certificate has open are closed.",
        "Está por encima de todo lo que hay en `clients`. Cuando el fichero se vuelve a leer, se cierran las conexiones que tenga abiertas uno de estos certificados.",
      ],
      warning: [
        "With several nodes each reads its own file: it still gets in through every node that has not read it again.",
        "Si hay varios nodos, cada uno lee su propio fichero: el certificado sigue entrando por los nodos que todavía no lo han vuelto a leer.",
      ],
      without: ["None is denied.", "No se deniega ninguno."],
    },
    "denied_certificates[]": {
      summary: ["A certificate that is denied.", "Un certificado que se deniega."],
    },
    "denied_certificates[](certificate)": {
      title: ["Certificate", "Certificado"],
      summary: ["Which certificate it is.", "Qué certificado es."],
    },
    "denied_certificates[].issuer_and_serial_number": {
      summary: [
        "The certificate with that number that an authority signed.",
        "El certificado con ese número que firmó una autoridad.",
      ],
      description: [
        "It is in what the authority signed, and cannot be changed: deny by it.",
        "El número está en lo que firmó la autoridad y no se puede cambiar: es la mejor manera de denegarlo.",
      ],
    },
    "denied_certificates[].issuer_and_serial_number.issuer_file": {
      summary: [
        "The certificate of the authority that signed it, in PEM, and nothing else.",
        "El certificado de la autoridad que lo firmó, en PEM, y nada más.",
      ],
      description: [
        "It must be one of `listen.client_ca_file`.",
        "Tiene que ser una de las de `listen.client_ca_file`.",
      ],
    },
    "denied_certificates[].issuer_and_serial_number.serial_number": {
      summary: [
        "The serial number of the certificate, in hexadecimal, with or without `:`.",
        "El número de serie del certificado, en hexadecimal, con `:` o sin ellos.",
      ],
      description: [
        "64 digits at most: `openssl x509 -in client.pem -noout -serial` says it.",
        "64 dígitos como mucho. Lo dice `openssl x509 -in client.pem -noout -serial`.",
      ],
    },
    "denied_certificates[].certificate_sha256": {
      summary: ["The certificate with that SHA-256.", "El certificado con ese SHA-256."],
      description: [
        "Somebody who has a certificate signed with ECDSA can give it another fingerprint, and it gets in if its client is enrolled by `issuer_and_subject_of`.",
        "Quien tiene un certificado firmado con ECDSA puede hacer que tenga otra huella, y con ella entra si su cliente está dado de alta con `issuer_and_subject_of`.",
      ],
    },
    catalogue: {
      title: ["PostgreSQL", "PostgreSQL"],
      summary: [
        "The PostgreSQL where the server keeps everything but the keys.",
        "El PostgreSQL en el que el servidor guarda todo menos las claves.",
      ],
    },
    "catalogue.host": {
      summary: [
        "The name or the address of PostgreSQL, or the folder of its Unix socket.",
        "El nombre o la dirección de PostgreSQL, o la carpeta de su socket de Unix.",
      ],
      description: [
        "The connection is over TLS unless PostgreSQL is local, and no setting turns that off.",
        "La conexión va sobre TLS, salvo que PostgreSQL esté en la misma máquina, y ningún ajuste lo quita.",
      ],
    },
    "catalogue.port": {
      summary: ["Its port.", "Su puerto."],
    },
    "catalogue.database": {
      summary: ["The database.", "La base de datos."],
    },
    "catalogue.user": {
      summary: ["The role the server connects as.", "El rol con el que se conecta el servidor."],
      description: [
        "It must be able to create the schema, or own it.",
        "Tiene que poder crear el esquema, o ser su propietario.",
      ],
    },
    "catalogue.password_file": {
      summary: [
        "A file with the password of the role and nothing else, in one line.",
        "Un fichero con la contraseña del rol y nada más, en una línea.",
      ],
    },
    "catalogue.schema": {
      summary: [
        "The schema of the catalogue, made if it is not there.",
        "El esquema del catálogo, que se crea si no existe.",
      ],
      description: [
        "One catalogue in each. Lower-case letters, digits and `_`, 63 at most, not starting with a digit.",
        "En cada uno hay un solo catálogo. Letras minúsculas, dígitos y `_`, 63 como mucho, y no empieza por un dígito.",
      ],
    },
    "catalogue.ca_file": {
      summary: [
        "The authorities that may have signed the certificate of PostgreSQL, in PEM.",
        "Las autoridades que pueden haber firmado el certificado de PostgreSQL, en PEM.",
      ],
      description: [
        "They are added to those of the system. Giving it asks for TLS with a local PostgreSQL too.",
        "Se añaden a las del sistema. Si se escribe, se pide TLS también a un PostgreSQL de la misma máquina.",
      ],
      without: ["Only those of the system.", "Solo las del sistema."],
    },
    "catalogue.connect_timeout_seconds": {
      summary: ["How long connecting may take.", "Cuánto puede tardar en conectarse."],
    },
    "catalogue.statement_timeout_seconds": {
      summary: [
        "How long PostgreSQL may take for one statement.",
        "Cuánto puede tardar PostgreSQL en una sentencia.",
      ],
      description: [
        "Then nothing of the change is saved, and the client is answered General Failure.",
        "Si tarda más, no se guarda nada del cambio, y al cliente se le responde General Failure.",
      ],
    },
    "catalogue.idle_connections": {
      summary: [
        "How many connections stay open when nobody uses them.",
        "Cuántas conexiones se quedan abiertas cuando nadie las usa.",
      ],
      description: [
        "Set it to how many requests you expect at once, and see that `max_connections` of PostgreSQL leaves room for them.",
        "Lo adecuado es el número de peticiones que se esperan a la vez, y que el `max_connections` de PostgreSQL deje sitio para todas.",
      ],
    },
    "catalogue.new_timeline_is_a_restore": {
      summary: [
        "Whether a PostgreSQL that began a new timeline is taken as one that went back to a copy.",
        "Si un PostgreSQL que empezó otra línea de tiempo se toma por uno que volvió a una copia.",
      ],
      description: [
        "Then the server performs nothing until somebody accepts it. A standby that takes over begins one too.",
        "Entonces el servidor no hace ninguna operación hasta que alguien lo acepta. Una réplica que toma el relevo también empieza otra.",
      ],
      warning: [
        "With `false`, a PostgreSQL that goes back to a point in time is not seen, and keys that were destroyed or revoked since may be used. Only if the standby lacks nothing, because its replication is synchronous.",
        "Con `false` no se detecta un PostgreSQL que vuelve a un momento anterior, y se podrían usar claves que se destruyeron o se revocaron desde entonces. Solo si a la réplica no le falta nada, porque su replicación es síncrona.",
      ],
    },
    plugin: {
      title: ["Where the keys are", "Dónde están las claves"],
      summary: [
        "What keeps the keys. A server has exactly one.",
        "Lo que guarda las claves. Un servidor tiene exactamente uno.",
      ],
    },
    "plugin.name": {
      summary: [
        "The plugin, by the name it gives itself.",
        "El plugin, por el nombre que se da a sí mismo.",
      ],
      description: [
        "With `process`, the name that plugin says; otherwise one of those this program has.",
        "Con `process`, el nombre que dice ese plugin; si no, uno de los que tiene este programa.",
      ],
      warning: [
        "A catalogue belongs to one plugin, and does not open with another. To use another, start with an empty schema.",
        "Un catálogo es de un solo plugin, y no se abre con otro. Para usar otro hay que empezar con un esquema vacío.",
      ],
      values: {
        software: [
          "Keeps the keys itself, sealed inside the catalogue.",
          "Guarda él mismo las claves, selladas dentro del catálogo.",
        ],
        kmip: ["Keeps them in another KMIP server.", "Las guarda en otro servidor KMIP."],
      },
    },
    "plugin.process": {
      summary: [
        "Where the plugin is, if it runs in a process of its own.",
        "Dónde está el plugin, si funciona en un proceso propio.",
      ],
      description: [
        "The system starts it, and not the server. Without it the server does not start.",
        "Lo arranca el sistema, y no el servidor. Sin él, el servidor no arranca.",
      ],
      without: ["The plugin is inside the server.", "El plugin está dentro del servidor."],
    },
    "plugin.process.socket": {
      summary: [
        "The path of the socket of the plugin, in a folder of its own.",
        "La ruta del socket del plugin, en una carpeta solo para él.",
      ],
      description: [
        "With no `..` and no symbolic link in it.",
        "Sin `..` y sin enlaces simbólicos.",
      ],
    },
    "plugin.process.user_id": {
      summary: [
        "The number of the user the plugin runs as.",
        "El número del usuario con el que funciona el plugin.",
      ],
      description: [
        "Neither root nor 65534, which is what the kernel calls a user that it cannot name: `id -u` says it.",
        "Ni root ni 65534, que es como llama el núcleo a un usuario que no puede nombrar. Lo dice `id -u`.",
      ],
    },
    "plugin.libraries_sha256": {
      summary: [
        "The libraries of others the plugin may load, by the SHA-256 of each.",
        "Las bibliotecas ajenas que puede cargar el plugin, por el SHA-256 de cada una.",
      ],
      description: [
        "It stops an update that nobody approved, and not a plugin that lies. The log of the server has each file it loads with its SHA-256.",
        "Detiene una actualización que nadie ha aprobado, pero no a un plugin que miente. En el registro del servidor está cada fichero que carga, con su SHA-256.",
      ],
      without: ["Nobody checks them.", "Nadie las comprueba."],
    },
    "plugin.libraries_sha256[]": {
      summary: ["The SHA-256 of a library.", "El SHA-256 de una biblioteca."],
    },
    "plugin.max_message_bytes": {
      summary: [
        "The most data of one call, though the plugin says it takes more.",
        "El máximo de datos de una llamada, aunque el plugin diga que admite más.",
      ],
    },
    "plugin.max_concurrent": {
      summary: [
        "The most calls at once, though the plugin says it takes more.",
        "El máximo de llamadas a la vez, aunque el plugin diga que admite más.",
      ],
      description: [
        "This times `max_message_bytes` bounds the memory that its answers take: 1.3 GiB with the defaults.",
        "Multiplicado por `max_message_bytes` da la memoria que pueden ocupar sus respuestas: 1,3 GiB con los valores por defecto.",
      ],
    },
    "plugin.timeout_seconds": {
      summary: [
        "How long one call to the plugin may take, its wait for a place included.",
        "Cuánto puede tardar una llamada al plugin, contando lo que espera su turno.",
      ],
    },
    "plugin.may_destroy_later": {
      summary: [
        "Whether Destroy is offered with a backend that erases a key some time after it is asked.",
        "Si se ofrece Destroy con un backend que borra una clave algún tiempo después de pedírselo.",
      ],
      description: [
        "It changes nothing with a backend that erases at once. When a key will be erased is in the audit trail, in the line of its Destroy.",
        "Con un backend que borra en el momento no cambia nada. Cuándo se borrará una clave está en la auditoría, en la línea de su Destroy.",
      ],
      warning: [
        "With `true`, a client is told that a key was destroyed while its material still exists. Until the backend erases it, somebody with access to the backend may bring it back, and use it there.",
        "Con `true`, a un cliente se le dice que una clave está destruida cuando su material todavía existe. Hasta que el backend lo borre, alguien con acceso al backend puede recuperarla y usarla allí.",
      ],
    },
    "plugin.backend": {
      summary: [
        "The backend the keys of the catalogue are in, as the backend calls itself.",
        "El backend en el que están las claves del catálogo, por el nombre que se da a sí mismo.",
      ],
      description: [
        "Only to accept another, when the keys were moved: the server says the name when it does not start. Take it out afterwards.",
        "Solo para aceptar otro, cuando se han trasladado las claves: el servidor dice el nombre cuando no arranca. Después hay que quitarlo.",
      ],
      warning: [
        "With a backend that does not have the keys, none can be used, and a Destroy answers success while the key stays in the first backend. Stop the other nodes first.",
        "Con un backend que no tiene las claves no se puede usar ninguna, y un Destroy responde que ha ido bien mientras la clave sigue en el primer backend. Antes hay que parar los otros nodos.",
      ],
      without: [
        "The server does not start with another backend than the one it has had.",
        "El servidor no arranca con otro backend que el que ha tenido.",
      ],
    },
    "plugin.settings": {
      summary: ["The settings of the plugin.", "Los ajustes del plugin."],
      without: ["The plugin is given none.", "Al plugin no se le da ninguno."],
    },
    "plugin.settings(process)": {
      summary: [
        "The settings of the plugin, which are its own.",
        "Los ajustes del plugin, que son cosa suya.",
      ],
      description: [
        "The server passes them on as they are written, and does not know what is right in them. They may have a secret, so they are never shown. A path in them is for the other process: write it whole.",
        "El servidor se los pasa como están escritos, y no sabe si son correctos. Puede haber un secreto entre ellos, así que nunca se muestran. Una ruta que haya en ellos es para el otro proceso: hay que escribirla entera.",
      ],
      without: ["The plugin is given none.", "Al plugin no se le da ninguno."],
    },
    "plugin.settings(software)": {
      summary: [
        "The settings of the software plugin, which keeps the keys itself, sealed inside the catalogue.",
        "Los ajustes del plugin de software, que guarda él mismo las claves, selladas dentro del catálogo.",
      ],
    },
    "plugin.settings(software).master_keys": {
      summary: [
        "The master keys it opens the keys with.",
        "Las claves maestras con las que abre las claves.",
      ],
      description: [
        "Keep a copy of each, and never beside the copies of the catalogue: without it no key is opened.",
        "Hay que guardar una copia de cada una, y nunca junto a las copias del catálogo: sin ella no se abre ninguna clave.",
      ],
    },
    "plugin.settings(software).master_keys[]": {
      summary: ["A master key.", "Una clave maestra."],
    },
    "plugin.settings(software).master_keys[].number": {
      summary: ["Its number.", "Su número."],
      description: [
        "A number is of one key for ever: give a new key one that was never used.",
        "Un número es de una clave para siempre: a una clave nueva hay que darle uno que no se haya usado nunca.",
      ],
    },
    "plugin.settings(software).master_keys[].file": {
      summary: [
        "The file that has it, which `kmipkit-server create-master-key` makes.",
        "El fichero que la tiene, que crea `kmipkit-server create-master-key`.",
      ],
      description: [
        "Whether it is there is found when the server starts.",
        "Si existe o no se ve cuando arranca el servidor.",
      ],
    },
    "plugin.settings(software).seal_with": {
      summary: [
        "The number of the master key that seals the new keys.",
        "El número de la clave maestra que sella las claves nuevas.",
      ],
      description: ["One of `master_keys`.", "Una de las de `master_keys`."],
    },
    "plugin.settings(software).max_concurrent": {
      summary: ["How many calls it takes at the same time.", "Cuántas llamadas atiende a la vez."],
    },
    "plugin.settings(software).max_message_bytes": {
      summary: ["The largest data of one call.", "Los datos más grandes de una llamada."],
      description: [
        "More is Server Limit Exceeded.",
        "Si son más, se responde Server Limit Exceeded.",
      ],
    },
    "plugin.settings(software).max_streams": {
      summary: [
        "How many long data in pieces may be half way at the same time.",
        "Cuántos datos largos por partes puede haber a medias a la vez.",
      ],
    },
    "plugin.settings(software).stream_idle_seconds": {
      summary: [
        "How long a long data in pieces waits for its next piece.",
        "Cuánto espera la parte siguiente de unos datos largos.",
      ],
    },
    "plugin.settings(kmip)": {
      summary: [
        "The settings of the KMIP bridge, which keeps the keys in another KMIP server.",
        "Los ajustes del puente KMIP, que guarda las claves en otro servidor KMIP.",
      ],
    },
    "plugin.settings(kmip).host": {
      summary: [
        "The name or the address of the other server.",
        "El nombre o la dirección del otro servidor.",
      ],
    },
    "plugin.settings(kmip).port": {
      summary: ["Its port, of KMIP in TTLV over TLS.", "Su puerto, el de KMIP en TTLV sobre TLS."],
    },
    "plugin.settings(kmip).server_name": {
      summary: [
        "The name its certificate must have, if it is not `host`.",
        "El nombre que tiene que tener su certificado, si no es `host`.",
      ],
      without: ["It is `host`.", "Es `host`."],
    },
    "plugin.settings(kmip).server_ca_file": {
      summary: [
        "The authorities that may have signed its certificate, in PEM.",
        "Las autoridades que pueden haber firmado su certificado, en PEM.",
      ],
    },
    "plugin.settings(kmip).certificate_file": {
      summary: [
        "The certificate of this server for the other one, in PEM, with its chain.",
        "El certificado de este servidor para el otro, en PEM, con su cadena.",
      ],
    },
    "plugin.settings(kmip).key_file": {
      summary: ["Its private key, in PEM.", "Su clave privada, en PEM."],
    },
    "plugin.settings(kmip).profile": {
      summary: [
        "What is known of the other server, as `product/version`.",
        "Lo que se sabe del otro servidor, como `producto/versión`.",
      ],
      description: [
        "`docs/plugin-kmip.md` lists them. Give it if yours is there.",
        "Están en `docs/plugin-kmip.md`. Si el servidor está en esa lista, conviene escribirlo.",
      ],
      without: ["It is taken to follow the standard.", "Se supone que sigue la norma."],
    },
    "plugin.settings(kmip).connections": {
      summary: [
        "How many calls it takes at the same time, each with a connection.",
        "Cuántas llamadas atiende a la vez, cada una con una conexión.",
      ],
    },
    "plugin.settings(kmip).connect_seconds": {
      summary: [
        "How long opening a connection may take.",
        "Cuánto puede tardar en abrirse una conexión.",
      ],
      description: ["Less than `plugin.timeout_seconds`.", "Menos que `plugin.timeout_seconds`."],
    },
    "plugin.settings(kmip).max_message_bytes": {
      summary: ["The largest data of one call.", "Los datos más grandes de una llamada."],
      description: [
        "More is Server Limit Exceeded: long data goes in pieces. Write 1 KiB less than the largest message of the other server, if that is not 1 MiB.",
        "Si son más, se responde Server Limit Exceeded: los datos largos van por partes. Hay que escribir 1 KiB menos que el mensaje más grande del otro servidor, si no es de 1 MiB.",
      ],
    },
    "plugin.settings(kmip).max_streams": {
      summary: [
        "How many long data may be half way at the same time, of all the clients.",
        "Cuántos datos largos puede haber a medias a la vez, de todos los clientes.",
      ],
      description: [
        "Keep it above `streams.max_per_client`, or one client can take them all.",
        "Tiene que ser mayor que `streams.max_per_client`; si no, un solo cliente puede ocuparlos todos.",
      ],
    },
    "plugin.settings(kmip).stream_idle_seconds": {
      summary: [
        "How long a long data waits for its next piece.",
        "Cuánto espera la parte siguiente de unos datos largos.",
      ],
    },
    "plugin.settings(kmip).oaep_hashes": {
      summary: [
        "The hashes with which the other server undoes RSA-OAEP, if it has the same one for the data and for the mask, and takes no label.",
        "Los hashes con los que el otro servidor deshace RSA-OAEP, si usa el mismo para los datos y para la máscara, y no admite etiqueta.",
      ],
      without: [
        "The server encrypts in any way, and what the other one does not undo is lost.",
        "El servidor cifra de cualquier manera, y lo que el otro no sabe deshacer se pierde.",
      ],
    },
    "plugin.settings(kmip).oaep_hashes[]": {
      summary: ["A hash.", "Un hash."],
      values: {
        "SHA-1": [
          "What KMIP takes for the mask when nobody says it.",
          "El que KMIP toma para la máscara cuando nadie lo dice.",
        ],
        "SHA-224": ["SHA-2 of 224 bits.", "SHA-2 de 224 bits."],
        "SHA-256": ["SHA-2 of 256 bits.", "SHA-2 de 256 bits."],
        "SHA-384": ["SHA-2 of 384 bits.", "SHA-2 de 384 bits."],
        "SHA-512": ["SHA-2 of 512 bits.", "SHA-2 de 512 bits."],
      },
    },
    "plugin.settings(kmip).identity": {
      summary: [
        "The name of the other server, the same in every node.",
        "El nombre del otro servidor, el mismo en todos los nodos.",
      ],
      description: [
        "This server does not start with another. If it has run already without a name, write this one in `plugin.backend` too, once.",
        "Este servidor no arranca con otro. Si ya ha funcionado sin un nombre, hay que escribir este también en `plugin.backend`, una sola vez.",
      ],
      without: ["It is `host` and `port`.", "Es `host` y `port`."],
    },
    "plugin.settings(other)": {
      summary: [
        "The settings of the plugin, which are its own.",
        "Los ajustes del plugin, que son cosa suya.",
      ],
      description: [
        "The plugin does not describe them, so they are never shown.",
        "El plugin no los describe, así que nunca se muestran.",
      ],
      without: ["The plugin is given none.", "Al plugin no se le da ninguno."],
    },
    journal: {
      title: ["What was left half done", "Lo que quedó a medias"],
      summary: [
        "What settles the operations that were left half done.",
        "Lo que termina las operaciones que quedaron a medias.",
      ],
    },
    "journal.interval_seconds": {
      summary: ["How often its task runs.", "Cada cuánto trabaja su tarea."],
      description: [
        "It asks the backend how it is, and settles what no request answers for any more.",
        "Le pregunta al backend cómo está, y termina lo que ya no atiende ninguna petición.",
      ],
    },
    "journal.look_for_seconds": {
      summary: [
        "How long it looks for a key after a creation whose outcome nobody knows.",
        "Cuánto tiempo busca una clave después de una creación que nadie sabe cómo acabó.",
      ],
      description: [
        "Shorter, and a key that arrives late stays in the backend with nobody knowing.",
        "Si es poco, una clave que llega tarde se queda en el backend sin que nadie lo sepa.",
      ],
    },
    compare: {
      title: ["Looking for keys that are gone", "La búsqueda de claves perdidas"],
      summary: [
        "The comparison of the catalogue with what the backend has.",
        "La comparación del catálogo con lo que tiene el backend.",
      ],
    },
    "compare.interval_seconds": {
      summary: [
        "How often, from the end of one to the start of the next.",
        "Cada cuánto, desde el final de una hasta el principio de la siguiente.",
      ],
      description: [
        "It asks the backend about each key, one at a time. It cannot be turned off.",
        "Le pregunta al backend por cada clave, de una en una. No se puede desactivar.",
      ],
    },
    "compare.confirm_after_seconds": {
      summary: [
        "How long after a backend said that it does not have a key it is asked again.",
        "Cuánto después de que un backend diga que no tiene una clave se le vuelve a preguntar.",
      ],
      description: [
        "Shorter, and a fault of a moment is taken for a lost key until the next comparison.",
        "Si es poco, un fallo momentáneo se toma por una clave perdida hasta la comparación siguiente.",
      ],
    },
    locate: {
      title: ["How much a search answers", "Cuánto responde una búsqueda"],
      summary: ["How much a search answers.", "Cuánto responde una búsqueda."],
    },
    "locate.maximum_items": {
      summary: [
        "The most identifiers one Locate answers.",
        "El máximo de identificadores con los que responde un Locate.",
      ],
      description: ["A client reads the rest in pages.", "El cliente lee el resto por páginas."],
    },
    "locate.count_up_to": {
      summary: [
        "Up to how many objects a search counts to say how many there are.",
        "Hasta cuántos objetos cuenta una búsqueda para decir cuántos hay.",
      ],
      description: [
        "Higher, and a search that finds many costs more each time.",
        "Cuanto más alto, más cuesta cada vez una búsqueda que encuentra muchos.",
      ],
    },
    "locate.maximum_attributes": {
      summary: [
        "The most attributes a Locate names.",
        "El máximo de atributos que nombra un Locate.",
      ],
      description: [
        "More is Server Limit Exceeded. The time PostgreSQL takes grows much faster than their number.",
        "Si son más, se responde Server Limit Exceeded. El tiempo que tarda PostgreSQL crece mucho más deprisa que el número de atributos.",
      ],
    },
    audit: {
      title: [
        "The key of the audit trail, and where it is sent",
        "La clave de la auditoría, y a dónde se envía",
      ],
      summary: [
        "The key of the audit trail, and where it is sent.",
        "La clave de la auditoría, y a dónde se envía.",
      ],
    },
    "audit.key_file": {
      summary: [
        "A file with the key of the chain, 64 hexadecimal digits.",
        "Un fichero con la clave de la cadena, 64 dígitos hexadecimales.",
      ],
      description: [
        "`openssl rand -hex 32` makes one. Without it, whoever can write in the database can make a chain that fits.",
        "Se crea con `openssl rand -hex 32`. Sin ella, quien pueda escribir en la base de datos puede hacer una cadena que cuadre.",
      ],
      warning: [
        "A catalogue keeps for good the key it was first opened with, or none: with another it does not open. Keep a copy, and not beside those of the catalogue.",
        "Un catálogo se queda para siempre con la clave con la que se abrió la primera vez, o sin ninguna: con otra no se abre. Hay que guardar una copia, y no junto a las del catálogo.",
      ],
      without: ["The chain has no key.", "La cadena no tiene clave."],
    },
    "audit.send_to": {
      summary: [
        "Where each line is sent too: a file, or `stdout`.",
        "A dónde se envía además cada línea: un fichero, o `stdout`.",
      ],
      description: [
        "Have it taken to where who administers this server cannot write.",
        "Conviene llevarlo a donde no pueda escribir quien administra este servidor.",
      ],
      without: ["The lines are only in the catalogue.", "Las líneas solo están en el catálogo."],
      values: {
        stdout: [
          "The standard output, which has nothing else.",
          "La salida estándar, que no tiene nada más.",
        ],
      },
    },
    "audit.refuse_after_seconds": {
      summary: [
        "For how long the lines may fail to be sent before the server performs nothing more.",
        "Durante cuánto tiempo pueden no enviarse las líneas antes de que el servidor deje de hacer operaciones.",
      ],
      warning: [
        "After that time every operation of a client is General Failure, until the lines are sent again.",
        "Pasado ese tiempo, a toda operación de un cliente se responde General Failure, hasta que las líneas se vuelvan a enviar.",
      ],
      without: [
        "The server goes on, and says so in its log and its status.",
        "El servidor sigue, y lo dice en su registro y en su estado.",
      ],
    },
    objects: {
      title: [
        "What every object is given, and how much it may have",
        "Lo que recibe cada objeto, y cuánto puede tener",
      ],
      summary: [
        "What every object is given, and how much it may have.",
        "Lo que recibe cada objeto, y cuánto puede tener.",
      ],
    },
    "objects.lease_time_seconds": {
      summary: [
        "The Lease Time of every object made from then on.",
        "El Lease Time de todos los objetos que se creen desde entonces.",
      ],
    },
    "objects.max_attributes": {
      summary: [
        "The most attributes an object may have.",
        "El máximo de atributos que puede tener un objeto.",
      ],
      description: [
        "More is Server Limit Exceeded. An object that has more already keeps them.",
        "Si son más, se responde Server Limit Exceeded. Un objeto que ya tiene más los conserva.",
      ],
    },
    "objects.max_attribute_bytes": {
      summary: [
        "The most bytes the attributes of an object may have together.",
        "El máximo de bytes que pueden ocupar juntos los atributos de un objeto.",
      ],
    },
    "objects.set_defaults": {
      summary: [
        "Whether the operation Set Defaults is performed, and what it left is used.",
        "Si se hace la operación Set Defaults, y se usa lo que dejó.",
      ],
      description: [
        "For the clients that have `SetDefaults` in their `operations`.",
        "Para los clientes que tienen `SetDefaults` en sus `operations`.",
      ],
      warning: [
        "With `true`, a client changes the keys of every other client: the algorithm, the length and the uses it leaves are those of each key that anybody asks for without saying them, also after a restart.",
        "Con `true`, un cliente cambia las claves de todos los demás: el algoritmo, la longitud y los usos que deja puestos son los de cualquier clave que alguien pida sin decirlos, también después de reiniciar el servidor.",
      ],
    },
    streams: {
      title: ["Data in several requests", "Datos en varias peticiones"],
      summary: [
        "Data that comes in several requests, kept in memory between them.",
        "Los datos que llegan en varias peticiones, que entre una y otra están en memoria.",
      ],
    },
    "streams.max_bytes": {
      summary: [
        "The most data of one of them, in all its requests.",
        "El máximo de datos de uno de ellos, entre todas sus peticiones.",
      ],
      description: [
        "More is Server Limit Exceeded, and ends it.",
        "Si son más, se responde Server Limit Exceeded, y se acaba.",
      ],
    },
    "streams.idle_timeout_seconds": {
      summary: ["How long it waits for its next request.", "Cuánto espera su petición siguiente."],
      description: [
        "The plugin forgets by itself too: with a longer time here, give it a longer one.",
        "El plugin también olvida por su cuenta: si aquí se da más tiempo, hay que darle más a él.",
      ],
    },
    "streams.max_per_client": {
      summary: [
        "How many of them one client may have half way.",
        "Cuántos puede tener a medias un cliente.",
      ],
      description: [
        "This times `max_bytes` is the most memory a client makes the server keep: 256 MiB with the defaults.",
        "Multiplicado por `max_bytes` da la memoria que un cliente puede hacer que ocupe el servidor: 256 MiB con los valores por defecto.",
      ],
    },
    key_pairs: {
      title: ["What Create Key Pair may ask", "Lo que puede pedir Create Key Pair"],
      summary: ["What Create Key Pair may ask.", "Lo que puede pedir Create Key Pair."],
    },
    "key_pairs.rsa_max_bits": {
      summary: [
        "The largest RSA key a client may have made.",
        "La clave RSA más grande que puede encargar un cliente.",
      ],
      description: [
        "Making one takes a processor for longer the larger it is. With less than 2048 no RSA key is made. One that is registered is not held to it.",
        "Cuanto más grande es, más tiempo ocupa un procesador crearla. Con menos de 2048 no se crea ninguna clave RSA. A una que se registra no se le aplica.",
      ],
    },
    "key_pairs.other_curves": {
      summary: [
        "The curves that NIST allows and does not recommend, for private keys.",
        "Las curvas que NIST permite y no recomienda, para claves privadas.",
      ],
      description: [
        "They are made, registered and sign only if they are written here. With a public key on one of them the server verifies always. If the backend has not one of them, it is refused all the same.",
        "Solo se crean, se registran y firman si están escritas aquí. Con una clave pública sobre cualquiera de ellas el servidor verifica siempre. Si el backend no tiene alguna, se rechaza igualmente.",
      ],
      without: [
        "There are P-224, P-256, P-384 and P-521 alone, and Ed25519.",
        "Solo hay P-224, P-256, P-384 y P-521, y Ed25519.",
      ],
    },
    "key_pairs.other_curves[]": {
      summary: ["A curve, by its name in KMIP.", "Una curva, por su nombre en KMIP."],
      values: {
        BRAINPOOLP256R1: ["Of Brainpool, of 256 bits.", "De Brainpool, de 256 bits."],
        BRAINPOOLP384R1: ["Of Brainpool, of 384 bits.", "De Brainpool, de 384 bits."],
        BRAINPOOLP512R1: ["Of Brainpool, of 512 bits.", "De Brainpool, de 512 bits."],
        SECP256K1: ["That of Bitcoin and of others like it.", "La de Bitcoin y otros parecidos."],
      },
    },
    signatures: {
      title: ["What is verified", "Lo que se verifica"],
      summary: ["What is verified.", "Lo que se verifica."],
    },
    "signatures.verify_sha1": {
      summary: [
        "Whether a signature made with SHA-1 is verified. None is made, whatever this says.",
        "Si se verifica una firma hecha con SHA-1. No se hace ninguna, diga lo que diga esto.",
      ],
      description: [
        "NIST SP 800-131A Rev. 2 allows it for signatures that are old and known to be. Who can make two texts with one SHA-1 can have one signed and show the other.",
        "NIST SP 800-131A Rev. 2 lo permite con firmas que son antiguas y se sabe que lo son. Quien puede hacer dos textos con el mismo SHA-1 puede conseguir que se firme uno y mostrar el otro.",
      ],
    },
    hash: {
      title: ["What Hash hashes with", "Con qué calcula Hash"],
      summary: [
        "What the operation Hash hashes with, besides SHA-2 and SHA-3.",
        "Con qué calcula la operación Hash, además de con SHA-2 y SHA-3.",
      ],
      description: [
        "Neither changes what signs, verifies or makes a MAC.",
        "Ninguno de los dos cambia con qué se firma, se verifica o se calcula un MAC.",
      ],
    },
    "hash.sha1": {
      summary: ["Whether it hashes with SHA-1.", "Si calcula con SHA-1."],
      description: [
        "It does not say that two texts are the same if somebody could choose them.",
        "No demuestra que dos textos sean iguales si alguien ha podido elegirlos.",
      ],
    },
    "hash.md5": {
      summary: ["Whether it hashes with MD5.", "Si calcula con MD5."],
      description: [
        "No standard of NIST has it. For a client that has sums of old files to compare, and nothing else.",
        "No está en ninguna norma del NIST. Es para un cliente que tiene que comparar hashes de ficheros antiguos, y para nada más.",
      ],
    },
    macs: {
      title: ["What makes a MAC", "Con qué se calcula un MAC"],
      summary: [
        "What MAC and MAC Verify make, besides HMAC and CMAC.",
        "Lo que calculan MAC y MAC Verify, además de HMAC y CMAC.",
      ],
    },
    "macs.cbc_mac": {
      summary: ["Whether they make a CBC-MAC.", "Si calculan un CBC-MAC."],
      description: [
        "ISO 9797-1, algorithms 1 to 5, and ISO 16609, with a key of AES or of 3DES: those that the backend has. For a client that speaks with one that knows no other.",
        "Son los algoritmos 1 a 5 de ISO 9797-1, y el de ISO 16609, con una clave AES o 3DES: los que tenga el backend. Es para un cliente que habla con otro que no conoce más.",
      ],
      warning: [
        "With `true`, whoever may ask for the CBC-MAC of texts of several lengths can make that of another text. Only where every text has the same length, or begins with it.",
        "Con `true`, quien puede pedir el CBC-MAC de textos de varias longitudes puede calcular el de otro texto. Solo donde todos los textos tienen la misma longitud, o empiezan con ella.",
      ],
    },
    "macs.shortest_tag": {
      summary: [
        "The fewest bytes of a CMAC or of a CBC-MAC that is cut short.",
        "El mínimo de bytes de un CMAC o de un CBC-MAC recortado.",
      ],
      description: ["Programs of payments use 4.", "Los programas de pagos usan 4."],
      warning: [
        "One of 4 bytes is guessed once in some four thousand million tries, and nothing here counts the tries of MAC Verify.",
        "Uno de 4 bytes se acierta una vez de cada cuatro mil millones de intentos, más o menos, y nada cuenta aquí los intentos de MAC Verify.",
      ],
    },
    random: {
      title: ["What RNG Retrieve gives", "Lo que da RNG Retrieve"],
      summary: ["What RNG Retrieve gives.", "Lo que da RNG Retrieve."],
    },
    "random.max_bytes": {
      summary: [
        "The most bytes one RNG Retrieve is given.",
        "El máximo de bytes que da un RNG Retrieve.",
      ],
      description: [
        "More is Server Limit Exceeded.",
        "Si son más, se responde Server Limit Exceeded.",
      ],
    },
    authorities: {
      title: ["Who signs certificates", "Quién firma certificados"],
      summary: [
        "Who signs certificates, for whom and which.",
        "Quién firma certificados, para quién y cuáles.",
      ],
      description: [
        "What is not written of one is not allowed.",
        "Lo que no se escribe de una autoridad no está permitido.",
      ],
      warning: [
        "A client that may certify gets a certificate with any name that is written here, and everybody who trusts the authority believes it.",
        "Un cliente que puede certificar consigue un certificado con cualquier nombre que esté escrito aquí, y todo el que confía en la autoridad se lo cree.",
      ],
      without: ["Certify and Re-certify are not offered.", "No se ofrecen Certify ni Re-certify."],
    },
    "authorities[]": {
      summary: [
        "An authority: a key that signs certificates, for whom and which.",
        "Una autoridad: una clave que firma certificados, para quién y cuáles.",
      ],
    },
    "authorities[].name": {
      summary: ["Its name, of your choice.", "Su nombre, el que se quiera."],
      description: [
        "It is what the log and the audit trail say.",
        "Es lo que dicen el registro y la auditoría.",
      ],
    },
    "authorities[].certificate_file": {
      summary: [
        "The certificate of the authority, in PEM, and nothing else.",
        "El certificado de la autoridad, en PEM, y nada más.",
      ],
      description: [
        "It must be of an authority. No certificate lasts longer than it.",
        "Tiene que ser el de una autoridad. Ningún certificado dura más que él.",
      ],
    },
    "authorities[].key": {
      summary: [
        "The Unique Identifier of its private key, a key of this server.",
        "El identificador (Unique Identifier) de su clave privada, que es una clave de este servidor.",
      ],
      description: [
        "Active, with Certificate Sign in its Cryptographic Usage Mask, not Extractable and with no Usage Limits. From then on it does nothing but certify.",
        "Activa, con Certificate Sign en su Cryptographic Usage Mask, no extraíble (Extractable) y sin Usage Limits. A partir de ese momento solo sirve para certificar.",
      ],
    },
    "authorities[].clients": {
      summary: [
        "The clients that may certify with it.",
        "Los clientes que pueden certificar con ella.",
      ],
      description: [
        "Each needs `Certify` or `ReCertify` in its `operations` too. The key is of the tenant of these clients, which is one.",
        "Cada uno necesita además `Certify` o `ReCertify` en sus `operations`. La clave es de la organización de estos clientes, que es una sola.",
      ],
    },
    "authorities[].clients[]": {
      summary: ["The name of a client of this file.", "El nombre de un cliente de este fichero."],
    },
    "authorities[].max_days": {
      summary: ["The most days a certificate lasts.", "El máximo de días que dura un certificado."],
      description: [
        "One lasts that long when the client does not say. Nobody publishes which were revoked, so the shorter the better.",
        "Es lo que dura cuando el cliente no lo dice. Nadie publica cuáles se han revocado, así que cuanto menos, mejor.",
      ],
    },
    "authorities[].subject": {
      summary: [
        "What the subject of a certificate may have.",
        "Lo que puede tener el sujeto de un certificado.",
      ],
      description: [
        "A request with another part, or another value, is refused.",
        "Se rechaza una petición que tenga otra parte u otro valor.",
      ],
    },
    "authorities[].subject.C": {
      summary: ["The countries, in two capital letters.", "Los países, en dos letras mayúsculas."],
      without: ["No certificate has it.", "Ningún certificado la tiene."],
    },
    "authorities[].subject.C[]": {
      summary: [
        "A text, or a dot and a name of DNS: any name under it.",
        "Un texto, o un punto y un nombre de DNS: cualquier nombre que haya debajo.",
      ],
    },
    "authorities[].subject.ST": {
      summary: ["The states or provinces.", "Las provincias o los estados."],
      without: ["No certificate has it.", "Ningún certificado la tiene."],
    },
    "authorities[].subject.ST[]": {
      summary: [
        "A text, or a dot and a name of DNS: any name under it.",
        "Un texto, o un punto y un nombre de DNS: cualquier nombre que haya debajo.",
      ],
    },
    "authorities[].subject.L": {
      summary: ["The places.", "Las localidades."],
      without: ["No certificate has it.", "Ningún certificado la tiene."],
    },
    "authorities[].subject.L[]": {
      summary: [
        "A text, or a dot and a name of DNS: any name under it.",
        "Un texto, o un punto y un nombre de DNS: cualquier nombre que haya debajo.",
      ],
    },
    "authorities[].subject.O": {
      summary: ["The organizations.", "Las organizaciones."],
      without: ["No certificate has it.", "Ningún certificado la tiene."],
    },
    "authorities[].subject.O[]": {
      summary: [
        "A text, or a dot and a name of DNS: any name under it.",
        "Un texto, o un punto y un nombre de DNS: cualquier nombre que haya debajo.",
      ],
    },
    "authorities[].subject.OU": {
      summary: ["The units of an organization.", "Las unidades de una organización."],
      without: ["No certificate has it.", "Ningún certificado la tiene."],
    },
    "authorities[].subject.OU[]": {
      summary: [
        "A text, or a dot and a name of DNS: any name under it.",
        "Un texto, o un punto y un nombre de DNS: cualquier nombre que haya debajo.",
      ],
    },
    "authorities[].subject.CN": {
      summary: ["The common names.", "Los nombres comunes."],
      without: ["No certificate has it.", "Ningún certificado la tiene."],
    },
    "authorities[].subject.CN[]": {
      summary: [
        "A text, or a dot and a name of DNS: any name under it.",
        "Un texto, o un punto y un nombre de DNS: cualquier nombre que haya debajo.",
      ],
    },
    "authorities[].dns_names": {
      summary: [
        "The names of DNS a certificate may have.",
        "Los nombres de DNS que puede tener un certificado.",
      ],
      description: [
        "One with an asterisk is allowed only if it is written with it.",
        "Uno con asterisco solo se permite si está escrito con él.",
      ],
      without: ["No certificate has one.", "Ningún certificado tiene uno."],
    },
    "authorities[].dns_names[]": {
      summary: [
        "A name, `a.example.com`, or all under one, `.example.com`.",
        "Un nombre, `a.example.com`, o todos los que hay debajo de uno, `.example.com`.",
      ],
    },
    "authorities[].ip_addresses": {
      summary: [
        "The addresses a certificate may have.",
        "Las direcciones que puede tener un certificado.",
      ],
      without: ["No certificate has one.", "Ningún certificado tiene una."],
    },
    "authorities[].ip_addresses[]": {
      summary: [
        "An address, `192.0.2.1`, or a network, `192.0.2.0/24`.",
        "Una dirección, `192.0.2.1`, o una red, `192.0.2.0/24`.",
      ],
    },
    "authorities[].key_usage": {
      summary: [
        "What the key of a certificate may do (Key Usage).",
        "Lo que puede hacer la clave de un certificado (Key Usage).",
      ],
      description: [
        "A certificate has those its request asks for, or all of these if it asks for none. To sign certificates is not one: no authority is certified.",
        "Un certificado tiene los usos que pide su petición, o todos estos si no pide ninguno. Firmar certificados no es uno de ellos: no se certifica a ninguna autoridad.",
      ],
      without: ["`digital_signature` alone.", "Solo `digital_signature`."],
    },
    "authorities[].key_usage[]": {
      summary: ["A use of a key.", "Un uso de una clave."],
      values: {
        digital_signature: [
          "To sign, as a server and a client do in TLS.",
          "Firmar, como hacen en TLS un servidor y un cliente.",
        ],
        content_commitment: [
          "To sign what cannot be denied later.",
          "Firmar lo que después no se puede negar.",
        ],
        key_encipherment: [
          "To encrypt keys. Not of a key on a curve.",
          "Cifrar claves. No es de una clave sobre una curva.",
        ],
        data_encipherment: [
          "To encrypt data. Not of a key on a curve.",
          "Cifrar datos. No es de una clave sobre una curva.",
        ],
        key_agreement: [
          "To agree on keys. Not of a key of RSA.",
          "Acordar claves. No es de una clave RSA.",
        ],
      },
    },
    "authorities[].extended_key_usage": {
      summary: [
        "What a certificate may be shown for (Extended Key Usage).",
        "Para qué se puede presentar un certificado (Extended Key Usage).",
      ],
      description: [
        "A certificate has those its request asks for, or all of these if it asks for none.",
        "Un certificado tiene los que pide su petición, o todos estos si no pide ninguno.",
      ],
    },
    "authorities[].extended_key_usage[]": {
      summary: ["A purpose.", "Una finalidad."],
      values: {
        server_auth: ["A server of TLS.", "Un servidor de TLS."],
        client_auth: ["A client of TLS.", "Un cliente de TLS."],
        code_signing: ["Who signs a program.", "Quien firma un programa."],
      },
    },
    validate: {
      title: ["What Validate trusts", "En qué confía Validate"],
      summary: ["What Validate trusts.", "En qué confía Validate."],
      warning: [
        "No revocation list is read: a certificate that its authority revoked is Valid, unless it is an object of this server that was revoked here.",
        "No se lee ninguna lista de revocación: un certificado que revocó su autoridad es Valid, salvo que sea un objeto de este servidor y se haya revocado aquí.",
      ],
      without: ["Validate is not offered.", "No se ofrece Validate."],
    },
    "validate.trusted_file": {
      summary: [
        "The certificates at which a chain may end, in PEM.",
        "Los certificados en los que puede acabar una cadena, en PEM.",
      ],
      description: [
        "Those of the authorities you trust. They are not those of `listen`, nor of `authorities`, unless you write them.",
        "Los de las autoridades en las que se confía. No son los de `listen` ni los de `authorities`, salvo que se escriban aquí.",
      ],
    },
    status_socket: {
      title: ["Whether it can serve", "Si puede dar servicio"],
      summary: [
        "The path of a Unix socket the server makes, which says whether it can serve.",
        "La ruta de un socket de Unix que crea el servidor, y que dice si puede dar servicio.",
      ],
      description: [
        "`kmipkit-server status`, `metrics`, `compare`, `key adopt` and `restored accept` ask there.",
        "Ahí preguntan `kmipkit-server status`, `metrics`, `compare`, `key adopt` y `restored accept`.",
      ],
      warning: [
        "Who can write in the socket can also give the keys of the backend to a client: do not open it to others.",
        "Quien puede escribir en el socket puede también darle a un cliente las claves del backend: no hay que abrírselo a otros.",
      ],
      without: [
        "There is no socket, and a catalogue that is restored from a copy cannot be accepted.",
        "No hay socket, y no se puede aceptar un catálogo restaurado de una copia.",
      ],
    },
    metrics: {
      title: ["Numbers for Prometheus", "Números para Prometheus"],
      summary: [
        "Numbers for Prometheus, over plain HTTP.",
        "Números para Prometheus, por HTTP sin cifrar.",
      ],
      without: ["They are given to nobody over HTTP.", "No se dan a nadie por HTTP."],
    },
    "metrics.address": {
      summary: [
        "The IP address and the port where they are given, at `/metrics`.",
        "La dirección IP y el puerto en los que se dan, en `/metrics`.",
      ],
      description: ["Another port than that of `listen`.", "Un puerto distinto del de `listen`."],
    },
    "metrics.beyond_this_machine": {
      summary: [
        "Whether the address may be one that other machines reach.",
        "Si la dirección puede ser una a la que llegan otras máquinas.",
      ],
      description: [
        "With `false`, an address that is not of the loopback is an error.",
        "Con `false`, una dirección que no es de la propia máquina (loopback) es un error.",
      ],
      warning: [
        "Who asks for the metrics proves nothing: say `true` only if the address is in a network of its own.",
        "Quien pide las métricas no demuestra quién es: `true` solo si la dirección está en una red aparte.",
      ],
    },
    console: {
      title: ["This console", "Esta consola"],
      summary: [
        "This console, on an address of its own.",
        "Esta consola, en una dirección propia.",
      ],
      description: [
        "A client gets in if its block has `console`, with its certificate and the password of one of its users.",
        "Un cliente entra si su bloque tiene `console`, con su certificado y la contraseña de uno de sus usuarios.",
      ],
      without: ["There is no console.", "No hay consola."],
    },
    "console.address": {
      summary: [
        "The address and the port of the console, over TLS.",
        "La dirección y el puerto de la consola, sobre TLS.",
      ],
      description: [
        "Another than those of `listen` and `metrics`. It has the certificate, the TLS and the authorities of `listen`.",
        "Distintos de los de `listen` y `metrics`. El certificado, el TLS y las autoridades son los de `listen`.",
      ],
    },
    "console.session_idle_seconds": {
      summary: [
        "How long a session lasts with nothing asked.",
        "Cuánto dura una sesión en la que no se pide nada.",
      ],
      description: [
        "No more than `console.session_longest_seconds`. What the page asks by itself does not count.",
        "No más que `console.session_longest_seconds`. Lo que la página pide por sí sola no cuenta.",
      ],
    },
    "console.session_longest_seconds": {
      summary: ["How long a session lasts at most.", "Cuánto dura como mucho una sesión."],
    },
    "console.sessions_per_user": {
      summary: [
        "Sessions of one user that are open at once.",
        "Las sesiones de un usuario abiertas a la vez.",
      ],
      description: [
        "Less than `console.max_sessions`. One more ends the one that has been idle for longest.",
        "Menos que `console.max_sessions`. Una más acaba con la que lleva más tiempo sin usarse.",
      ],
    },
    "console.max_sessions": {
      summary: [
        "Sessions that are open at once, of everybody.",
        "Las sesiones abiertas a la vez, de todos.",
      ],
      description: [
        "One more ends the one that has been idle for longest.",
        "Una más acaba con la que lleva más tiempo sin usarse.",
      ],
    },
    "console.allow_changes": {
      summary: [
        "Whether the console may change things, and not only look.",
        "Si la consola puede cambiar cosas, y no solo mirar.",
      ],
      description: [
        "Only for the clients whose `console` is `change`.",
        "Solo para los clientes cuyo `console` es `change`.",
      ],
      warning: [
        "Who can change the configuration can give itself any permission.",
        "Quien puede cambiar la configuración puede darse a sí mismo cualquier permiso.",
      ],
    },
    "console.kmip": {
      summary: [
        "Whether the console may ask for operations of KMIP.",
        "Si la consola puede pedir operaciones de KMIP.",
      ],
      description: [
        "As the client that is signed in: what it may ask is in its `operations`, and it reaches its own objects.",
        "Como el cliente que ha iniciado la sesión: lo que puede pedir está en sus `operations`, y llega a sus propios objetos.",
      ],
      warning: [
        "Whoever is signed in can destroy from a browser the keys their client may destroy.",
        "Quien ha iniciado la sesión puede destruir desde un navegador las claves que puede destruir su cliente.",
      ],
    },
    "console.kmip_secret_material": {
      summary: [
        "Whether a key that is secret may reach the browser, not wrapped.",
        "Si una clave secreta puede llegar al navegador sin envolver.",
      ],
      description: [
        "With `false` a Get or an Export of one is Permission Denied in the console, and nothing changes at the door of KMIP.",
        "Con `false`, a un Get o un Export de una de ellas se responde Permission Denied en la consola. En la puerta de KMIP no cambia nada.",
      ],
      warning: [
        "With `true`, keys go to a browser in the clear: to its memory, to the file somebody downloads, and to whatever else runs there. Nothing calls them back.",
        "Con `true`, las claves van en claro a un navegador: a su memoria, al fichero que alguien descargue y a cualquier otra cosa que funcione allí. No hay manera de recogerlas después.",
      ],
    },
    log_level: {
      title: ["How much is logged", "Cuánto se registra"],
      summary: ["How much the server logs.", "Cuánto escribe el servidor en su registro."],
      description: [
        "The log goes to the standard error, one line each.",
        "El registro va a la salida de error estándar, una línea por mensaje.",
      ],
      values: {
        off: ["Nothing.", "Nada."],
        error: [
          "What fails and somebody has to look at.",
          "Lo que falla y alguien tiene que mirar.",
        ],
        warn: [
          "Also who was refused at the door, and what the catalogue and the backend do not say alike.",
          "También a quién se rechazó en la puerta, y en qué no coinciden el catálogo y el backend.",
        ],
        info: [
          "Also what was refused and why, and each operation the journal settles.",
          "También qué se rechazó y por qué, y cada operación que resuelve el diario.",
        ],
        debug: [
          "Also each connection, each request and each call to the plugin.",
          "También cada conexión, cada petición y cada llamada al plugin.",
        ],
        trace: ["Everything.", "Todo."],
      },
    },
  },
};
