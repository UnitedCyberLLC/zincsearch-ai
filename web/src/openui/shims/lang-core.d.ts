// The console's TypeScript (4.7) cannot parse the declaration files of @openuidev/lang-core or zod 4, so the few
// functions the console uses are declared here. tsconfig `paths` points the two imports at these files; the
// real packages are what Vite bundles at run time.
export interface ElementNode {
  type: "element";
  typeName: string;
  props: Record<string, unknown>;
  partial: boolean;
}
export interface ParseResult {
  root: ElementNode | null;
  stateDeclarations: Record<string, unknown>;
  queryStatements: { statementId: string; toolAST: ASTNode; argsAST: ASTNode; defaultsAST: ASTNode; refreshAST: ASTNode | null; deps: string[]; complete: boolean }[];
  meta: { incomplete: boolean; unresolved: string[]; orphaned: string[]; statementCount: number; errors: { message: string }[] };
}
export interface Parser {
  parse(text: string): ParseResult;
}
export interface DefinedComponent {
  name: string;
  description: string;
  component: unknown;
}
export interface Library {
  components: Record<string, DefinedComponent>;
  toJSONSchema(): unknown;
  prompt(options?: { preamble?: string; additionalRules?: string[]; examples?: string[] }): string;
}
export function defineComponent(config: { name: string; description: string; props: unknown; component: unknown }): DefinedComponent;
export function createLibrary(input: { root?: string; components: DefinedComponent[]; componentGroups?: { name: string; components: string[]; notes?: string[] }[] }): Library;
export function createParser(schema: unknown, rootName?: string): Parser;

// Runtime: queries, state and evaluation (OpenUI Lang 1.0).
export interface Store {
  get(name: string): unknown;
  set(name: string, value: unknown, options?: { pristine?: boolean }): void;
  subscribe(listener: () => void): () => void;
  initialize(defaults: Record<string, unknown>, persisted: Record<string, unknown>): void;
  dispose(): void;
}
export function createStore(): Store;
export interface ToolProvider {
  callTool(toolName: string, args: Record<string, unknown>): Promise<unknown>;
}
export interface QueryNode {
  statementId: string;
  toolName: string;
  args: unknown;
  defaults: unknown;
  deps: unknown;
  refreshInterval?: number;
  complete: boolean;
}
export interface QueryManager {
  evaluateQueries(nodes: QueryNode[]): void;
  getResult(statementId: string): unknown;
  isLoading(statementId: string): boolean;
  invalidate(statementIds?: string[]): void;
  subscribe(listener: () => void): () => void;
  activate(): void;
  dispose(): void;
}
export function createQueryManager(toolProvider: ToolProvider | null): QueryManager;
export interface EvaluationContext {
  getState(name: string): unknown;
  resolveRef(name: string): unknown;
}
export type ASTNode = unknown;
export function evaluate(node: ASTNode, context: EvaluationContext): unknown;
export function evaluateRoot(result: ParseResult, evalCtx: { ctx: EvaluationContext; library: Library; store: Store | null }): ElementNode | null;
export type ActionStep =
  | { type: "run"; statementId: string; refType: "query" | "mutation" }
  | { type: "continue_conversation"; message: string; context?: unknown }
  | { type: "open_url"; url: string }
  | { type: "set"; target: string; valueAST: ASTNode }
  | { type: "reset"; targets: string[] }
  | { type: "custom_action"; name: string; params: Record<string, unknown> };
export interface ActionPlan {
  steps: ActionStep[];
}
