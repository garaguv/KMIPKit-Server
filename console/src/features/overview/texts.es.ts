import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, number } = formats.es;

const objects = { one: "objeto", many: "de objetos", other: "objetos" };

export const es: typeof en = {
  answer: {
    besides: "Qué más va mal",
    notServing: "El servidor no está disponible",
    serving: "El servidor está disponible",
    servingWith: (things) =>
      `El servidor está disponible, con ${count(things, { one: "aviso", other: "avisos" })}`,
    well: "Nada va mal, que el servidor sepa.",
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
  now: {
    asked: "Última consulta",
    backend: "El backend",
    comparison: "La última comparación",
    found: ({ objects: all, gone, back, different, unknown }) =>
      gone + back + different + unknown === 0
        ? `El catálogo y el backend coinciden: ${count(all, objects)} con clave.`
        : `De ${count(all, objects)} con clave: ${count(gone, { one: "perdida", other: "perdidas" })}, ${count(different, { one: "distinta", other: "distintas" })} y ${count(back, { one: "que ha vuelto", other: "que han vuelto" })}. Claves que no son de ningún objeto: ${number(unknown)}.`,
    neverCompared: "Todavía no ha terminado ninguna.",
    title: "Ahora mismo",
  },
  restored: {
    compared: "Ya se ha comparado, y se puede aceptar.",
    notCompared: "Antes de aceptarlo, una comparación tiene que llegar hasta el final.",
  },
  server: {
    builtOn: "Construido sobre",
    console: "La consola escucha en",
    https: "KMIP sobre HTTPS escucha en",
    inLab: "Sus certificados y su clave maestra son de prueba",
    kmip: "KMIP escucha en",
    lab: "Es un laboratorio",
    metrics: "Las métricas escuchan en",
    product: "Producto",
    source: "Su código fuente",
    started: "Arrancó",
    title: "El servidor",
    vendor: "Fabricante",
    versions: "Versiones de KMIP",
    what: "qué es el servidor",
  },
  status: "cómo está el servidor",
  title: "Resumen",
  underWay: "En curso",
  use: {
    atMost: (most) => `de ${number(most)} como mucho`,
    byOperation: "Peticiones por operación",
    connections: "Conexiones abiertas",
    metrics: "Ver las métricas",
    none: "Ninguna",
    nothing: "Nadie ha pedido nada desde que arrancó.",
    objects: "Objetos con clave",
    objectsHint: "En la última comparación",
    oldest: "Operación abierta más antigua",
    oldestHint: "En el diario",
    others: "Las demás",
    perMinute: "Peticiones por minuto, desde que se abrió esta pantalla",
    requests: "Peticiones desde que arrancó",
    title: "Cuánto se usa",
    unknown: "Ahora no se sabe",
    what: "los números del servidor",
    wrong: (some) =>
      some === 0
        ? "Ninguna se rechazó ni falló"
        : count(some, { one: "rechazada o fallida", other: "rechazadas o fallidas" }),
  },
  was: {
    notServing: "La última vez que respondió no estaba disponible:",
    serving: (things) =>
      things === 0
        ? "La última vez que respondió estaba disponible, y nada iba mal:"
        : `La última vez que respondió estaba disponible, con ${count(things, { one: "aviso", other: "avisos" })}:`,
    title: "Sin conexión con el servidor: no se sabe si da servicio",
    wrong: "Lo que iba mal entonces",
  },
};
