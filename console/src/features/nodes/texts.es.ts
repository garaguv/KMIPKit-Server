import type { en } from "./texts.en";

export const es: typeof en = {
  address: "Se conecta a PostgreSQL desde",
  counted:
    "Son los que PostgreSQL ve conectados. Una máquina que ha desaparecido sigue aquí 40 segundos más, y también kmipkit-server audit verify mientras se ejecuta.",
  description: "Los servidores que funcionan como uno solo, y cómo está cada uno.",
  here: "Este",
  how: "Cómo está",
  itsConsole: "Solo lo dice su propia consola",
  node: "Nodo",
  nodes: "los nodos",
  none: {
    description:
      "Al menos este debería estar aquí. Si se conecta a PostgreSQL a través de un pooler, los nodos no pueden saber unos de otros: cada uno necesita una conexión propia.",
    title: "PostgreSQL no ve ningún nodo",
  },
  several: {
    description:
      "Un cliente que se quita del fichero, o un certificado que se deniega, sigue entrando por todos los nodos que no lo hayan vuelto a leer. Hay que mirar la consola de cada uno.",
    title: "Cada nodo lee su fichero de configuración por su cuenta",
  },
  since: "Conectado desde",
  socket: "Un socket Unix, en la misma máquina",
  title: "Nodos",
  unknown: "Ahora no se sabe",
};
