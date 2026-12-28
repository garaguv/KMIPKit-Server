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
    not_signed_in: "No hay ninguna sesión iniciada.",
    timeout: "El servidor no ha respondido a tiempo.",
    too_large: "Es demasiado grande para el servidor.",
    too_many_attempts: "Demasiados intentos.",
    unexpected_answer: "Lo que ha respondido no es el servidor, o hay algo entre medias.",
    unreachable: "El servidor no responde.",
    wrong_user_or_password: "El usuario o la contraseña no son correctos.",
  },
  metric: {},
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
  run: {
    done: "Terminado",
    failed: "Ha fallado",
    never: "Nunca se ha pedido",
    running: "En curso",
    stopped: "Detenido",
  },
  setting: {},
  state: {
    Active: "Activo",
    Compromised: "Comprometido",
    Deactivated: "Desactivado",
    Destroyed: "Destruido",
    DestroyedCompromised: "Destruido y comprometido",
    PreActive: "Todavía no activo",
  },
  verification: {
    broken: "Rota",
    fits: "Es correcta",
    never: "Nunca se ha comprobado",
    running: "Comprobándose",
    unread: "No se ha leído hasta el final",
  },
};
