// What the screens know of the server: a hook for each call, named after its operationId in the contract.
// Those that read lose their verb (getStatus: useStatus; listNodes: useNodes), and the others keep it
// (signIn: useSignIn).
export { ApiProvider } from "./ApiProvider";
export { ApiError } from "./request";
export {
  type May,
  type Session,
  SessionContext,
  type SessionState,
  useMay,
  useSession,
  useSessionState,
  useSignIn,
  useSignOut,
} from "./session";
