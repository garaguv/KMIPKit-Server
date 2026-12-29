import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, duration, number } = formats.es;

const objects = { one: "objeto", many: "de objetos", other: "objetos" };

export const es: typeof en = {
  answer: {
    besides: "Qué más va mal",
    notServing: "No disponible",
    serving: "Disponible",
    servingWith: "Disponible, con avisos",
    toLook: (things) =>
      `El servidor da servicio, y hay ${count(things, { one: "cosa", other: "cosas" })} que mirar.`,
    well: "El servidor da servicio, y nada va mal que él sepa.",
  },
  catalogue:
    "Se arregla fuera de la consola: PostgreSQL, o la red hasta él. Mientras no responda nadie puede iniciar sesión, y solo se pueden ver esta pantalla, el backend y las métricas.",
  mend: {
    audit: "Ver la auditoría",
    backend: "Ver el backend",
    comparison: "Volver a comparar",
    configuration: "Ver la configuración",
    gone: "Ver los objetos que se han quedado sin clave",
    keys: "Ver la comparación",
    restored: "Compararlo y aceptarlo",
    settling: "Ver lo que quedó a medias",
  },
  restored: {
    compared: "Ya se ha comparado, y se puede aceptar.",
    notCompared: "Antes de aceptarlo, una comparación tiene que llegar hasta el final.",
  },
  status: "cómo está el servidor",
  title: "Resumen",
  was: {
    notServing: "La última vez que respondió no daba servicio:",
    serving: (things) =>
      things === 0
        ? "La última vez que respondió daba servicio, y nada iba mal:"
        : `La última vez que respondió daba servicio, y había ${count(things, { one: "cosa", other: "cosas" })} que mirar:`,
    title: "Sin conexión: el servidor no responde",
    wrong: "Lo que iba mal entonces",
  },
  backend: {
    calls: "Llamadas en la última hora",
    failed: "Rechazadas o fallidas",
    mean: "De media, cada una tarda",
    plugin: "Plugin",
    running: "Llamadas en el backend",
    title: "Backend",
    waiting: (some) =>
      some === 0
        ? "Ninguna espera su turno"
        : count(some, { one: "espera su turno", other: "esperan su turno" }),
  },
  database: {
    answers: "Responde en",
    connections: "Conexiones",
    ofAll: "De todos los programas que lo usan",
    silent: "No responde",
    size: "Tamaño de la base de datos",
    title: (version) => `PostgreSQL ${version}`,
  },
  last: {
    comparison: "La última comparación con el backend",
    found: ({ objects: all, gone, back, different, unknown }) =>
      gone + back + different + unknown === 0
        ? `El catálogo y el backend coinciden: ${count(all, objects)} con clave.`
        : `De ${count(all, objects)} con clave: ${count(gone, { one: "perdida", other: "perdidas" })}, ${count(different, { one: "distinta", other: "distintas" })} y ${count(back, { one: "que ha vuelto", other: "que han vuelto" })}. Claves que no son de ningún objeto: ${number(unknown)}.`,
    title: "En curso, y lo último",
    underWay: "En curso",
  },
  machine: {
    aDisk: "Disco",
    byServer: (some) => `Este servidor: ${some}.`,
    cores: (cores) => `Procesador, ${count(cores, { one: "núcleo", other: "núcleos" })}`,
    disk: (what) => `Disco de ${what}`,
    disks: { audit_trail: "la auditoría", configuration: "la configuración" },
    files: "Ficheros abiertos",
    free: (size) => `${size} libres`,
    limit: "Lo que este servidor puede usar",
    load: (means) => `Carga de la máquina en 1, 5 y 15 minutos: ${means.join(" · ")}.`,
    machine: "La máquina",
    memory: "Memoria",
    nodes: "Ver los nodos",
    of: (some, all) => `${some} de ${all}`,
    processor: "Procesador",
    title: "Infraestructura",
    up: (time) => `Este nodo lleva en marcha ${time}.`,
    what: "dónde funciona el servidor",
  },
  objects: {
    byState: "Por estado",
    byType: "Por tipo",
    counted: "Contados:",
    notCounted: "Aún no se han contado: PostgreSQL no ha respondido, o los está contando.",
    see: "Ver los objetos",
    title: "Objetos",
    total: "En el catálogo",
    types: {
      Certificate: "Certificados",
      CertificateRequest: "Peticiones de certificado",
      OpaqueObject: "Objetos opacos",
      PGPKey: "Claves PGP",
      PrivateKey: "Claves privadas",
      PublicKey: "Claves públicas",
      SecretData: "Datos secretos",
      SplitKey: "Claves partidas",
      SymmetricKey: "Claves simétricas",
    },
  },
  server: {
    builtOn: "Construido sobre",
    inLab: "Sus certificados y su clave maestra son de prueba",
    lab: "Es un laboratorio",
    node: "Este nodo",
    product: "Producto",
    source: "Su código fuente",
    started: "Arrancó",
    title: "Más sobre este servidor",
    vendor: "Fabricante",
    versions: "Versiones de KMIP",
    what: "qué es el servidor",
  },
  services: {
    address: "Dirección",
    caption: "Lo que escucha y lo que el servidor usa",
    connections: "Conexiones",
    inTheFile: "En la configuración",
    inside: "Dentro del servidor",
    names: {
      console: "Consola web",
      https: "KMIP sobre HTTPS",
      kmip: "KMIP sobre TLS",
      metrics: "Métricas",
      plugin: "Plugin",
      postgresql: "PostgreSQL",
      status_socket: "Socket de estado",
    },
    notCounted: "No se cuentan",
    nothing: "—",
    plain: (protocol) => `${protocol}, sin TLS`,
    protocol: "Protocolo",
    protocols: {
      console: "HTTPS",
      https: "HTTPS",
      kmip: "KMIP en TTLV",
      metrics: "HTTP",
      plugin: "gRPC, por un socket Unix",
      postgresql: "PostgreSQL",
      status_socket: "Socket Unix",
    },
    service: "Servicio",
    state: "Estado",
    states: { active: "Activo", failing: "Con fallos", off: "Apagado" },
    title: "Servicios",
    tls: (protocol, versions) => `${protocol}, TLS ${versions}`,
    turnOn: "Activarlo en la configuración",
    what: {
      console: "Esta página",
      https: "Para los clientes que mandan KMIP en JSON, XML o TTLV por HTTP",
      kmip: "La puerta de los clientes",
      metrics: "Los números que lee Prometheus",
      plugin: "Lo que habla con el backend, donde están las claves",
      postgresql: "Donde está el catálogo",
      status_socket: "Para los comandos status, compare y key adopt, en la misma máquina",
    },
    withKmip: "Con KMIP sobre TLS",
  },
  unknown: "Aquí no se sabe",
  use: {
    all: "Todas",
    atMost: (most) => `de ${number(most)} como mucho`,
    byOperation: "Peticiones por operación",
    connections: "Conexiones abiertas",
    failed: "Rechazadas o fallidas",
    failedShort: "Fallidas",
    failedOf: (failed, all) =>
      `${number(failed)} de ${count(all, { one: "petición", many: "de peticiones", other: "peticiones" })}`,
    failures: "Por qué se rechazaron o fallaron",
    lessThanOne: "< 1 %",
    line: "Peticiones por segundo, de media en cada minuto",
    longer: "> 30 s",
    mean: "De media",
    meanOf: (time) => `De media: ${time}`,
    metrics: "Ver las métricas",
    nearlyAll: "El 95 % tarda",
    none: "Aún ninguna",
    nothing: "Nadie ha pedido nada en este tiempo.",
    now: "Peticiones por segundo",
    of: "Operación",
    operation: "Operación",
    others: (some) => `Ver ${count(some, { one: "más", other: "más" })} en las métricas`,
    p95: "El 95 % tarda",
    peak: (most) => `Máximo: ${number(most)}`,
    requests: "Peticiones",
    since: (seconds, node) =>
      seconds >= 3600
        ? `En la última hora, en el nodo ${node}.`
        : `En ${duration(seconds)}, desde que arrancó el nodo ${node}.`,
    soon: "La línea empieza con el segundo minuto",
    title: "KMIP",
    upTo: (time) => `≤ ${time}`,
    what: "cuánto se usa el servidor",
  },
};
