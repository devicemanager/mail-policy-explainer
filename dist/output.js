"use strict";
// Output helper functions — coloured terminal output
Object.defineProperty(exports, "__esModule", { value: true });
exports.goodNews = goodNews;
exports.badPractice = badPractice;
exports.badNews = badNews;
exports.informational = informational;
exports.header = header;
const reset = '\x1b[0m';
const green = '\x1b[32m';
const yellow = '\x1b[33m';
const red = '\x1b[31m';
const white = '\x1b[97m';
function goodNews(message) {
    console.log(`${green}✅\t${message}${reset}`);
}
function badPractice(message) {
    console.log(`${yellow}🟨\t${message}${reset}`);
}
function badNews(message) {
    console.log(`${red}❌\t${message}${reset}`);
}
function informational(message) {
    console.log(`${white}ℹ️\t${message}${reset}`);
}
function header(message) {
    console.log(`\n${white}── ${message} ──${reset}`);
}
//# sourceMappingURL=output.js.map