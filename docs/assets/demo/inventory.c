// Sample program for the README demo GIF (docs/assets/demo/demo.tape).
// Small on purpose: a switch, a struct and a loop, each in its own function.
#include <stdio.h>

enum kind { TOOL, FOOD, BOOK, TOY };

struct item {
    const char *name;
    enum kind kind;
    int qty;
    int weight;
};

int shipping_cost(enum kind k, int weight)
{
    switch (k) {
    case TOOL: return weight * 4;
    case FOOD: return weight * 2 + 10;
    case BOOK: return 5;
    case TOY:  return weight + 7;
    default:   return -1;
    }
}

int item_cost(const struct item *it)
{
    return it->qty * shipping_cost(it->kind, it->weight);
}

int order_cost(const struct item *items, int n)
{
    int total = 0;
    for (int i = 0; i < n; i++)
        total += item_cost(&items[i]);
    return total;
}

int main(void)
{
    struct item cart[] = {
        { "hammer", TOOL, 2, 3 },
        { "apples", FOOD, 6, 1 },
        { "manual", BOOK, 1, 2 },
        { "kite",   TOY,  1, 1 },
    };
    printf("%d\n", order_cost(cart, 4));
    return 0;
}
