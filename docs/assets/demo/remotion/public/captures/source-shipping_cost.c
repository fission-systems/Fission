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
