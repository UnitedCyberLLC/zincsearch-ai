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
