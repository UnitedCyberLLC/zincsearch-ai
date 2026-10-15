// See lang-core.d.ts: a loose declaration of the part of zod 4 that library.ts uses.
export interface Schema {
  describe(text: string): Schema;
  optional(): Schema;
}
export const string: () => Schema;
export const number: () => Schema;
export const any: () => Schema;
export const array: (item: Schema) => Schema;
export const object: (shape: Record<string, Schema>) => Schema;
declare function enum_(values: string[]): Schema;
export { enum_ as enum };
