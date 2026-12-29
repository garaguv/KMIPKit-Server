import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count } = formats.es;

export const es: typeof en = {
  address: "Se conecta a PostgreSQL desde",
  alone: "PostgreSQL no ve ningún otro.",
  counted:
    "Son los que PostgreSQL ve conectados. Una máquina que ha desaparecido sigue aquí 40 segundos más, y también kmipkit-server audit verify mientras se ejecuta.",
  description: "Los servidores que funcionan como uno solo, sobre el mismo catálogo.",
  here: "Este",
  how: {
    degraded: "Este nodo está disponible, con avisos",
    not_serving: "Este nodo no está disponible",
    serving: "Este nodo está disponible",
    unknown: "Ahora no se sabe cómo está este nodo",
  },
  node: "Nodo",
  nodes: "los nodos",
  none: {
    description:
      "Al menos este debería estar aquí. Si se conecta a PostgreSQL a través de un pooler, los nodos no pueden saber unos de otros: cada uno necesita una conexión propia.",
    title: "PostgreSQL no ve ningún nodo",
  },
  others: (more) =>
    `PostgreSQL ve ${count(more, { one: "nodo más", other: "nodos más" })}. Cómo está cada uno solo lo dice su propia consola.`,
  several: {
    description:
      "Un cliente que se quita del fichero, o un certificado que se deniega, sigue entrando por todos los nodos que no lo hayan vuelto a leer. Hay que mirar la consola de cada uno.",
    title: "Cada nodo lee su fichero de configuración por su cuenta",
  },
  since: "Conectado desde",
  socket: "Un socket Unix, en la misma máquina",
  title: "Nodos",
  why: "Ver qué va mal",
};
