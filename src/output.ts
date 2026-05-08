// Output helper functions — coloured terminal output

const reset = '\x1b[0m';
const green  = '\x1b[32m';
const yellow = '\x1b[33m';
const red    = '\x1b[31m';
const white  = '\x1b[97m';

export function goodNews(message: string): void {
  console.log(`${green}✅\t${message}${reset}`);
}

export function badPractice(message: string): void {
  console.log(`${yellow}🟨\t${message}${reset}`);
}

export function badNews(message: string): void {
  console.log(`${red}❌\t${message}${reset}`);
}

export function informational(message: string): void {
  console.log(`${white}ℹ️\t${message}${reset}`);
}

export function header(message: string): void {
  console.log(`\n${white}── ${message} ──${reset}`);
}
