import { formats } from "#i18n";

import type { en } from "./texts.en";

const { duration } = formats.es;

export const es: typeof en = {
  about: {
    open: "Licencia y código",
    source: "Código fuente:",
    title: "Qué es este servidor",
  },
  account: {
    leave: {
      lost: "Lo que se ha cambiado en esta pantalla no se ha guardado, y se pierde.",
      title: "¿Cerrar sesión sin guardar?",
    },
    client: "Cliente",
    ends: "La sesión termina",
    endsIn: (idle, longest) =>
      idle < longest
        ? `En ${duration(idle)} si no se usa la página, y en ${duration(longest)} en cualquier caso`
        : `En ${duration(longest)}`,
    may: "Puede",
    mayDo: (what) =>
      [
        what.includes("change") ? "Mirar y hacer cambios" : "Mirar, sin cambiar nada",
        ...(what.includes("kmip") ? ["usar KMIP"] : []),
      ].join("; "),
    signOut: "Cerrar sesión",
    signOutFailed: (why) => `No se ha podido cerrar la sesión: ${why}`,
    user: "Usuario",
  },
  components: "Componentes",
  broken: {
    page: "No se ha podido mostrar la página: hay que volver a cargarla",
    title: "La consola ha fallado",
  },
  environment: { notForProduction: "No apto para producción", notices: "Avisos del servidor" },
  gate: {
    asking: "Preguntando al servidor quién hay aquí",
    failed: "No se ha podido preguntar al servidor quién hay aquí",
    title: "Consola",
  },
  groups: {
    access: "Acceso",
    backend: "Backend",
    keys: "Claves",
    server: "Servidor",
  },
  jump: {
    byId: (id) => `El objeto con el identificador ${id}`,
    byIdIn: (id, tenant) => `El objeto con el identificador ${id} en la organización ${tenant}`,
    byName: (name) => `Los objetos cuyo nombre contiene ${name}`,
    hintOfTenants:
      "Una pantalla o algo que hacer, por su nombre, o un objeto por su identificador o por una parte de uno de sus nombres. Un identificador se busca en la organización default, y hay una línea para cada una de las demás.",
    hint: "Una pantalla o algo que hacer, por su nombre, o un objeto por su identificador o por una parte de uno de sus nombres.",
  },
  mayNot: {
    title: "Sin acceso a la consola",
    why: (client) =>
      `El servidor conoce al cliente ${client}, pero su configuración no le da acceso a la consola.`,
  },
  notFound: {
    address: "Dirección:",
    back: "Ir al resumen",
    description:
      "Puede que la dirección sea de otra versión de la consola, o que tenga alguna letra mal.",
    nothing: "Aquí no hay ninguna pantalla",
    title: "No encontrado",
  },
  screenBroken: {
    title: "Esta pantalla ha fallado",
    why: "No se ha podido mostrar esta pantalla: hay que volver a cargar la página, o ir a otra",
  },
  screens: {
    audit: "Auditoría",
    backend: "Backend",
    clients: "Clientes",
    comparison: "Comparación",
    configuration: "Configuración",
    journal: "Diario",
    kmip: "KMIP",
    metrics: "Métricas",
    nodes: "Nodos",
    objects: "Objetos",
    overview: "Resumen",
  },
  server: {
    available: { label: "Disponible", means: "Da servicio, y nada va mal que el servidor sepa." },
    unavailable: {
      label: "No disponible",
      means: "Responde, pero ahora no puede atender a sus clientes: el resumen dice por qué.",
    },
    unreachable: {
      label: "Sin conexión",
      means: "No dice cómo está: puede que esté parado, o que la red no llegue hasta él.",
    },
    withWarnings: {
      label: "Disponible, con avisos",
      means: "Da servicio, pero algo va mal: el resumen dice qué.",
    },
  },
  sessionEnds: {
    idle: (seconds) => `La sesión termina en ${duration(seconds)} si no se usa la página.`,
    longest: (seconds) =>
      `La sesión termina en ${duration(seconds)}: ha llegado a su duración máxima. Después hay que volver a iniciar sesión.`,
  },
  version: (version) => `Versión ${version}`,
};
