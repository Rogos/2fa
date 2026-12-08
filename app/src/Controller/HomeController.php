<?php

declare(strict_types=1);

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Annotation\Route;

class HomeController extends AbstractController
{
    /**
     * @Route("/", name="home")
     */
    public function home()
    {
        return $this->render('home.html.twig');
    }

    /**
     * @Route("/alwaysAccessible", name="always_accessible")
     */
    public function alwaysAccessible()
    {
        return new Response('This page is accessible for any user any time');
    }

    /**
     * @Route("/authenticated", name="authenticated")
     */
    public function authenticated()
    {
        return new Response('This page is accessible for authenticated users only');
    }

    /**
     * @Route("/authenticatedExpression", name="authenticated_expression")
     */
    public function authenticatedExpression()
    {
        return new Response('This page is accessible for authenticated users only via expression');
    }
}
