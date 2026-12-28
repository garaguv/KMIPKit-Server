import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, number } = formats.es;

const objects = { one: "objeto", many: "de objetos", other: "objetos" };

export const es: typeof en = {
  catalogue:
    "Se arregla fuera de la consola: PostgreSQL, o la red hasta él. Mientras no responda nadie puede iniciar sesión, y solo se pueden ver esta pantalla, el backend y las métricas.",
  description: "Si el servidor puede atender peticiones, y qué conviene mirar.",
  health: {
    asked: "Última consulta",
    backend: "El backend",
    comparison: "La última comparación",
    found: ({ objects: all, gone, back, different, unknown }) =>
      gone + back + different + unknown === 0
        ? `El catálogo y el backend coinciden: ${count(all, objects)} con clave.`
        : `De ${count(all, objects)} con clave: ${number(gone)} sin ella en el backend, ${number(different)} distintas y ${number(back)} que han vuelto. Claves que no son de ningún objeto: ${number(unknown)}.`,
    neverCompared: "Todavía no ha terminado ninguna.",
    seeBackend: "Ver el backend",
    seeComparison: "Ver la comparación",
    serves: "El servidor",
    underWay: "En curso",
  },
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
  server: {
    builtOn: "Construido sobre",
    console: "La consola escucha en",
    https: "KMIP sobre HTTPS escucha en",
    kmip: "KMIP escucha en",
    metrics: "Las métricas escuchan en",
    product: "Producto",
    source: "Su código fuente",
    started: "Arrancó",
    title: "El servidor",
    vendor: "Fabricante",
    version: "Versión",
    versions: "Versiones de KMIP",
    what: "qué es el servidor",
  },
  status: "cómo está el servidor",
  title: "Resumen",
  wrong: {
    besides: "Qué más va mal",
    cannotServe: "Por qué no da servicio",
    degraded: "Qué va mal, aunque dé servicio",
  },
};
