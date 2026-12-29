import { formats } from "#i18n";

import type { en } from "./texts.en";

const { number } = formats.es;

export const es: typeof en = {
  calls: {
    atOnce: (most) => `de ${number(most)} a la vez`,
    description: "Lo que el servidor pide al plugin, en el momento en que se preguntó.",
    metrics: "Ver cuántas ha habido y cuánto han tardado",
    running: "Respondiéndose",
    timeout: "Lo más que puede tardar cada una",
    timeoutHint: "Después falla, sin respuesta",
    title: "Las llamadas",
    turn: "Hasta que termine otra",
    waiting: "Esperando turno",
  },
  can: {
    description: "Lo que el plugin dice de sí mismo, con los límites del servidor aplicados.",
    destroy: "Destrucción",
    finding: "Qué sabe el backend de ellas",
    keeps: "Atributos que guarda",
    keepsMeans:
      "El backend los aplica por sí mismo: el servidor le comunica cada cambio antes de escribirlo.",
    keys: "Las claves",
    labels: "Etiquetas",
    largest: "El mensaje más grande",
    listing: "Enumeración",
    none: "No hay",
    protection: "Protección",
    protectionMeans:
      "Cómo están protegidas las claves, tal como lo dice la Protection Storage Mask de KMIP.",
    storage: "Dónde están las claves",
    talking: "Cómo habla el servidor con él",
    title: "Qué sabe hacer",
    understands: "Novedades que entiende",
    understandsMeans:
      "Lo que se ha añadido al contrato y no se puede ignorar sin riesgo. El servidor no envía lo que no esté aquí.",
  },
  description: "El plugin con el que el servidor llega a las claves.",
  health: {
    degraded: "El backend funciona, y dice que algo va mal",
    down: "El backend no responde",
    ok: "El backend funciona",
    settling: "El backend ha vuelto, y todavía no se usa",
  },
  journal: "Ver el diario",
  kmip: {
    description:
      "Con este plugin y esta configuración. Lo que puede pedir de ello cada cliente está en sus permisos.",
    each: "Cada operación, y en qué versiones de KMIP",
    objects: "Tipos de objeto",
    operation: "Operación",
    operations: "Operaciones que hace el servidor, las pida quien las pida",
    title: "Qué hace el servidor en KMIP",
    versions: "Versiones de KMIP",
  },
  loaded: {
    caption: "Cada biblioteca, con el SHA-256 de su fichero",
    description: "Las que el plugin dice que ha cargado.",
    path: "Fichero",
    sha256: "SHA-256",
    title: "Bibliotecas de otros",
  },
  means: {
    down: "Lo que necesita una clave falla, y el servidor responde lo que sabe el catálogo.",
    settling: "Antes el servidor termina lo que quedó a medias.",
  },
  plugin: {
    apart: (user) => `En un proceso propio, del usuario ${user}`,
    contract: "Versiones del contrato",
    inside: "Dentro del servidor",
    name: "Nombre",
    title: "El plugin",
    vendor: "Fabricante",
    version: "Versión",
    what: "el plugin",
    where: "Dónde se ejecuta",
  },
  profiles: {
    caption: "Cada perfil, con su versión",
    description:
      "Los de OASIS que dice Query, con este plugin y esta configuración. Es lo que el servidor comprueba de sí mismo: no es una certificación.",
    name: "Perfil",
    none: {
      description:
        "Todos piden solo TLS 1.3, con dos conjuntos de cifrado, y operaciones que no todos los plugins tienen. Ese TLS no es el que hay por defecto, porque un cliente que solo hable TLS 1.2 no podría entrar.",
      setting: "Ver la versión de TLS",
      title: "El servidor no anuncia ningún perfil",
    },
    title: "Perfiles de KMIP",
    version: "Versión de KMIP",
    what: "los perfiles",
  },
  supports: {
    any: "Cualquiera, o no trata de una clave",
    call: "Qué hace",
    caption: "Cada llamada, con las claves que admite",
    description:
      "Las llamadas del contrato que responde, y con qué claves. Los tamaños están en bits, y si no hay ninguno escrito vale cualquiera.",
    keys: "Con qué claves",
    none: "Ninguna, salvo las que responden todos los plugins.",
    title: "Sus llamadas",
  },
  through: (name, version) => `El servidor lo usa con el plugin ${name} ${version}.`,
  title: "Backend",
};
