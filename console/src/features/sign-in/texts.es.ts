import type { en } from "./texts.en";

export const es: typeof en = {
  description: "Con un usuario del cliente que indica el certificado.",
  ended: "La sesión ha terminado. Hay que volver a iniciarla para continuar.",
  kept: (user) =>
    `Lo que ${user} estaba escribiendo sigue ahí, menos los secretos. Si entra otra persona, no lo ve.`,
  password: "Contraseña",
  submit: "Entrar",
  title: "Iniciar sesión",
  user: "Usuario",
};
